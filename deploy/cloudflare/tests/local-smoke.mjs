// Exercise workerd on loopback with disposable D1, R2 and Durable Object state.
import assert from "node:assert/strict";
import { execFileSync, fork } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import wrangler from "wrangler";

const root = fileURLToPath(new URL("../", import.meta.url));
const cli = join(root, "node_modules/wrangler/bin/wrangler.js");
const { rawConfig: template } = wrangler.experimental_readRawConfig({
  config: join(root, "wrangler.selfhosted.toml"),
});
const { account, uploads } = JSON.parse(readFileSync(
  join(root, "../../crates/envra-server/tests/relay_contract.json"), "utf8",
));
const cwd = mkdtempSync(join(tmpdir(), "envra-cloudflare-"));
const env = {
  ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false",
  WRANGLER_LOG_PATH: cwd, WRANGLER_HIDE_BANNER: "true",
};

// Read only public bindings from the template. Never use the operator's D1 ID,
// Worker secrets, routes, deploy hooks, database state or .dev.vars file.
function configure({ bundle, r2 }) {
  const [db] = template.d1_databases;
  const config = {
    name: "envra-local-smoke",
    compatibility_date: template.compatibility_date,
    main: join(root, bundle ? "dist/envra-worker.js" : template.main),
    rules: template.rules,
    vars: bundle ? {} : { ENVRA_MODE: template.vars.ENVRA_MODE },
    d1_databases: [{
      binding: db.binding, database_name: db.database_name, database_id: "local-smoke",
      migrations_dir: join(root, db.migrations_dir),
    }],
    ...(!bundle && { durable_objects: template.durable_objects, migrations: template.migrations }),
    ...(r2 && { r2_buckets: [{ binding: "BLOBS_R2", bucket_name: "envra-test-blobs" }] }),
  };
  writeFileSync(join(cwd, "wrangler.json"), JSON.stringify(config));
}

async function runWorker(check) {
  const child = fork(cli, [
    "dev", "--local", "--ip", "127.0.0.1", "--port", "0",
    "--inspector-port", "0", "--log-level", "error",
  ], { cwd, env, stdio: ["ignore", "ignore", "inherit", "ipc"] });
  const exit = once(child, "exit");
  try {
    const ready = once(child, "message", { signal: AbortSignal.timeout(45_000) });
    const result = await Promise.race([ready, exit]);
    assert.equal(typeof result[0], "string", "Wrangler exited before startup");
    const { event, ip, port } = JSON.parse(result[0]);
    assert.equal(event, "DEV_SERVER_READY");
    assert.equal(ip, "127.0.0.1");
    await check(`http://${ip}:${port}`);
  } finally {
    child.kill();
    await exit;
  }
}

async function checkSocket(base, { token, user_id, device_id }, send) {
  const socket = new WebSocket(base.replace("http:", "ws:") + "/v1/ws?token=" + encodeURIComponent(token));
  const message = async () => JSON.parse((await once(socket, "message", {
    signal: AbortSignal.timeout(10_000),
  }))[0].data);
  try {
    assert.deepEqual(await message(), { type: "ready", user_id, device_id });
    socket.send(JSON.stringify({ type: "ping", ts: 12 }));
    assert.deepEqual(await message(), { type: "pong", ts: 12 });
    const [event, envelope] = await Promise.all([message(), send()]);
    assert.deepEqual(event, { type: "envelope", envelope });
    return envelope;
  } finally {
    socket.close();
  }
}

async function smoke({ bundle = false, r2 = false }) {
  configure({ bundle, r2 });
  const setup = { setup_token: randomBytes(32).toString("hex"), username: "owner", password: "Owner-Test-123" };
  writeFileSync(join(cwd, ".dev.vars"), "ENVRA_BOOTSTRAP_TOKEN=" + setup.setup_token + "\n", { mode: 0o600 });
  if (!bundle) {
    execFileSync(process.execPath, [cli, "d1", "migrations", "apply", "DB", "--local"], {
      env, cwd, stdio: ["ignore", "ignore", "inherit"],
    });
  }
  await runWorker(async base => {
    async function request(path, options = {}, expected = 200) {
      const response = await fetch(base + path, {
        redirect: "error", signal: AbortSignal.timeout(15_000), ...options,
      });
      assert.equal(response.status, expected, `${path}: HTTP ${response.status}, expected ${expected}`);
      return response;
    }
    const post = async (path, data, token, status) => (await request(path, {
      method: "POST", body: JSON.stringify(data),
      headers: { "Content-Type": "application/json", ...(token && { Authorization: "Bearer " + token }) },
    }, status)).json();
    const info = async () => (await request("/v1/server/info")).json();
    const settings = await info();
    assert.equal(settings.mode, "self_hosted");
    assert.equal(settings.registration_enabled, false);
    assert.equal(settings.has_admin, false);
    assert.match(await (await request("/admin")).text(), /\/v1\/admin\/bootstrap/);
    await post("/v1/auth/register", account, null, 403);
    await post("/v1/admin/bootstrap", { ...setup, setup_token: "wrong" }, null, 401);
    const admin = await post("/v1/admin/bootstrap", setup);
    assert.equal((await info()).has_admin, true);
    await post("/v1/admin/bootstrap", setup, null, 409);
    await post("/v1/admin/users", { ...account, must_change_password: false }, admin.token);
    const session = await post("/v1/auth/login", account);
    assert.equal(session.account, account.account.toLowerCase());
    const health = await (await request("/health")).json();
    assert.equal(health.has_db, true);
    assert.equal(health.has_ws, !bundle);
    assert.equal(health.has_r2, r2);
    const peer = {
      ...account, account: "recipient", device_id: "dev_peer",
      device_cert: { ...account.device_cert, device_id: "dev_peer" },
    };
    await post("/v1/admin/users", { ...peer, must_change_password: false }, admin.token);
    const recipient = await post("/v1/auth/login", peer);
    await post("/v1/rooms", {
      room_id: "room", group_id: "g", room_kind: "channel", member_user_ids: [recipient.user_id],
    }, session.token);
    const send = async () => (await post("/v1/groups/g/messages", {
      sender_endpoint_id: session.user_id + ":" + session.device_id, epoch: 0, ciphertext_b64: "dGVzdA==",
    }, session.token)).envelope;
    if (bundle) await request("/v1/ws", {}, 503);
    const envelope = bundle ? await send() : await checkSocket(base, recipient, send);
    const sync = async seq => (await request("/v1/groups/g/envelopes?after_seq=" + seq, {
      headers: { Authorization: "Bearer " + recipient.token },
    })).json();
    assert.deepEqual(await sync(0), [envelope]);
    assert.deepEqual(await sync(envelope.seq_id), []);
    const auth = { Authorization: "Bearer " + session.token };
    for (const v of uploads) {
      const payload = v.json ? await post(v.path, v.json, session.token) : await (await request(v.path, {
        method: "POST", body: Buffer.from(v.raw_b64, "base64"),
        headers: { ...auth, "Content-Type": "application/octet-stream", "X-Blob-Sha256": v.header_sha256 },
      })).json();
      const raw = await request("/v1/blobs/" + payload.blob_id + "/raw", { headers: auth });
      assert.equal(Buffer.from(await raw.arrayBuffer()).toString("base64"), v.download_b64);
    }
  });
  console.log("Passed:", bundle ? "single file + fresh D1 (HTTP sync)" : "D1 migrations + WebSocket" + (r2 ? " + R2" : ""));
}

try {
  for (const options of [{}, { r2: true }, { bundle: true }]) {
    await smoke(options);
    rmSync(join(cwd, ".wrangler"), { force: true, recursive: true });
  }
} finally {
  rmSync(cwd, { force: true, recursive: true });
}
