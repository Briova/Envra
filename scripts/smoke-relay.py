"""Test a built Rust Relay on loopback using disposable credentials and data."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
from urllib import error, request


def password():
    return "Beta7" + secrets.token_hex(16)


class Relay:
    def __init__(self, binary, root):
        self.binary = binary.resolve(strict=True)
        self.root = root
        self.http = request.build_opener(request.ProxyHandler({}))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.bind = "127.0.0.1:%s" % listener.getsockname()[1]
        self.url = "http://" + self.bind

    def api(self, path, body=None, token=None, expected=200):
        req = request.Request(self.url + path)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if body is not None:
            req.add_header("Content-Type", "application/json")
            req.data = json.dumps(body).encode()
        try:
            response = self.http.open(req, timeout=10)
        except error.HTTPError as exc:
            response = exc
        with response:
            if response.status != expected:
                raise RuntimeError(f"{path} returned {response.status}, expected {expected}")
            return response.read().decode() if path == "/admin" else json.load(response)

    @contextlib.contextmanager
    def start(self, directory, **extra):
        env = dict(PATH=os.defpath, HOME=str(self.root), ENVRA_MODE="self_hosted",
                   ENVRA_BIND=self.bind, ENVRA_DATA_DIR=str(directory), **extra)
        log = self.root / "server.log"
        with log.open("wb") as out, subprocess.Popen(
            [self.binary], cwd=self.root, env=env, stdout=out, stderr=out
        ) as proc:
            try:
                for _ in range(200):
                    if proc.poll() is not None:
                        raise RuntimeError("Relay exited before becoming healthy")
                    try:
                        health = self.api("/health")
                        assert health["service"] == "envra-server"
                        break
                    except error.URLError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Relay failed its readiness check")
                assert self.api("/healthz")["status"] == "ok"
                assert "/v1/admin/bootstrap" in self.api("/admin")
                yield log.read_text()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def check(relay):
    api = relay.api
    data = relay.root / "data"
    admin = dict(username="admin", password=password())
    with relay.start(data) as log:
        info = api("/v1/server/info")
        assert info["mode"] == "self_hosted" and not info["registration_enabled"]
        assert not info["has_admin"]
        token = re.search(r"setup_[a-f0-9]{32}", log).group()
        setup = dict(admin, display_name="Team Admin", setup_token=token, server_name="Beta")
        api("/v1/admin/bootstrap", dict(setup, setup_token="invalid"), expected=401)
        session = api("/v1/admin/bootstrap", setup)["token"]
        api("/v1/admin/bootstrap", setup, expected=409)
        api("/v1/admin/users", dict(account="alice", display_name="Alice",
                                    password=password()), session)
    for directory in (data, relay.root / "restored"):
        if directory != data:
            # Copy only after shutdown, including any SQLite WAL and blob files.
            shutil.copytree(data, directory)
            with contextlib.closing(sqlite3.connect(directory / "envra_server.db")) as db:
                assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        with relay.start(directory) as log:
            assert "One-time setup token" not in log
            assert api("/v1/server/info")["has_admin"]
            session = api("/v1/admin/login", admin)["token"]
            users = api("/v1/admin/users", token=session)["users"]
            assert [user["account"] for user in users] == ["alice"]
    with relay.start(relay.root / "seeded", ENVRA_ADMIN_USERNAME=admin["username"],
                     ENVRA_ADMIN_PASSWORD=admin["password"]) as log:
        assert "One-time setup token" not in log
        assert api("/v1/admin/login", admin)["token"]
    print("Relay OK: health, setup, token replay rejection, restart, restore, headless login")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable Python assertions to run this check")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="envra-smoke-") as tmp:
        check(Relay(args.binary, Path(tmp)))
