#!/usr/bin/env bash
# Requires a local Docker Engine, Compose 2.24.4+ (!override), and Python 3.
# Only the disposable project's loopback ports, volumes and image are used.
set -euo pipefail
cd "$(dirname "$0")/.."
if docker compose version >/dev/null 2>&1; then
  compose=(docker compose)
else
  compose=(docker-compose)
fi
project="envra-check-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
probe=""
export ENVRA_HOST_IP=127.0.0.1 ENVRA_DOMAIN=localhost ENVRA_PORT=8080
export ENVRA_PUBLIC_URL=https://localhost ENVRA_DEPLOY_HOOK_URL="" COMPOSE_DISABLE_ENV_FILE=1
override=$(mktemp)
cat > "$override" <<'YAML'
services:
  envra-server:
    ports: !override ["127.0.0.1::8080"]
  caddy:
    ports: !override ["127.0.0.1::443"]
YAML
stack() {
  "${compose[@]}" -p "$project" -f deploy/docker-compose.yml -f "$override" --profile tls "$@"
}
cleanup() {
  if [[ -n ${probe:-} ]]; then docker rm -fv "$probe" >/dev/null; fi
  stack down --volumes --rmi local --timeout 2
  rm -f "$override"
}
trap cleanup EXIT
stack up --build -d --wait --wait-timeout 90
image=$(docker inspect -f '{{.Image}}' "$(stack ps -q envra-server)")

check_server() {
  python3 - "$(stack ps -q envra-server)" "$(stack ps -q caddy)" \
    "$(stack port envra-server 8080)" "$(stack port caddy 443)" "$1" <<'PY'
import http.client as http_client
import json, re, secrets, ssl, subprocess, sys, time

relay, proxy, http, https, phase = sys.argv[1:]
if not http.startswith("127.0.0.1:") or not https.startswith("127.0.0.1:"):
    sys.exit("Expected loopback-only published ports")

def api(path, body=None, ctx=None):
    conn = (http_client.HTTPSConnection("localhost", int(https.split(":")[1]), context=ctx, timeout=5)
            if ctx else http_client.HTTPConnection(http, timeout=5))
    try:
        conn.request("POST" if body else "GET", path, json.dumps(body) if body else None,
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{path} returned {response.status}")
        return json.load(response)
    finally:
        conn.close()

if phase == "setup":
    log = subprocess.check_output(["docker", "logs", relay], stderr=subprocess.STDOUT)
    token = re.search(rb"setup_[a-f0-9]{32}", log).group().decode()
    api("/v1/admin/bootstrap", dict(setup_token=token, username="admin", display_name="Admin",
                                  password="Aa1" + secrets.token_hex(16), server_name="Docker test"))

for attempt in range(40):
    try:
        cert = subprocess.check_output(["docker", "exec", proxy, "cat",
            "/data/caddy/pki/authorities/local/root.crt"], stderr=subprocess.DEVNULL)
        ctx = ssl.create_default_context(cadata=cert.decode())
        info = api("/v1/server/info", ctx=ctx)
        break
    except (OSError, RuntimeError, subprocess.CalledProcessError):
        if attempt == 39:
            raise
        time.sleep(0.5)
if not info["has_admin"] or info["server_name"] != "Docker test":
    sys.exit("Admin or server settings missing")
print(f"Compose {phase} OK (HTTP and verified Caddy TLS)")
PY
}
check_server setup
stack up --no-build --force-recreate -d --wait --wait-timeout 90 envra-server
check_server persistence

check_port() {
  local port="$1"
  shift
  probe=$(docker run -d --network none --health-interval=1s --health-start-period=1s "$@" "$image")
  for ((i=0; i<25; i++)); do
    if [[ $(docker inspect -f '{{.State.Health.Status}}' "$probe") == healthy ]]; then
      docker exec "$probe" curl --noproxy '*' -fsS "http://127.0.0.1:$port/health" >/dev/null
      docker rm -fv "$probe" >/dev/null
      probe=""
      echo "Docker health check OK on port $port"
      return
    fi
    sleep 1
  done
  echo "Health check failed on port $port" >&2
  return 1
}
check_port 9001 -e PORT=9001
check_port 9001 -e PORT=9001 -e ENVRA_PORT=
check_port 9002 -e PORT=9001 -e ENVRA_PORT=9002
check_port 9003 -e PORT=9001 -e ENVRA_PORT=9002 -e ENVRA_BIND=0.0.0.0:9003
