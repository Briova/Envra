// Run with npm test on Node >=22.13. No Cloudflare credentials, network, or persistent database.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { compileFunction } from "node:vm";
import ts from "typescript";

const apnsCatalog = "../../../crates/envra-server/locales/apns.json";
const alerts = JSON.parse(readFileSync(new URL(apnsCatalog, import.meta.url), "utf8"));

// Run the actual Worker entry point. Stub only bindings supplied by Wrangler.
const modules = ["security", "apns", "admin", "blobs", "index"].map(name => {
  const file = new URL(`../src/${name}.ts`, import.meta.url);
  const { outputText } = ts.transpileModule(readFileSync(file, "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  });
  return [`./${name}`, compileFunction(outputText, ["require", "exports"], { filename: file.pathname })];
});

function loadWorker() {
  const imports = new Map([
    ["cloudflare:workers", { DurableObject: class {} }],
    [apnsCatalog, { default: alerts }],
    ["../../../web/admin-selfhosted/index.html", { default: "<html></html>" }],
  ]);
  for (const [name, evaluate] of modules) {
    const exports = {};
    evaluate(path => imports.get(path), exports);
    imports.set(name, exports);
  }
  return imports.get("./index").default;
}

// Reproduce D1's prepared statement API and serial transaction boundary using SQLite.
class LocalD1 {
  sql = new DatabaseSync(":memory:");

  prepare(query) {
    let args = {};
    const execute = () => {
      const stmt = this.sql.prepare(query);
      const results = stmt.all(args);
      return { results, meta: { changes: this.sql.prepare("SELECT changes() AS n").get().n } };
    };
    return {
      bind(...values) {
        args = Object.fromEntries(values.map((v, i) => [`?${i + 1}`, v]));
        return this;
      },
      async first() { return execute().results[0] ?? null; },
      execute,
      async run() { return execute(); },
      async all() { return execute(); },
    };
  }

  async batch(statements) {
    this.beforeBatch?.();
    this.sql.exec("BEGIN");
    try {
      const results = [];
      for (const stmt of statements) results.push(stmt.execute());
      this.sql.exec("COMMIT");
      return results;
    } catch (error) {
      this.sql.exec("ROLLBACK");
      throw error;
    }
  }
}

async function setup(t) {
  const worker = loadWorker();
  const DB = new LocalD1();
  const { sql } = DB;
  t.after(() => sql.close());
  const env = { DB, ENVRA_MODE: "self_hosted" };
  const tasks = [];
  const ctx = { waitUntil: p => tasks.push(p) };
  const flush = () => Promise.all(tasks.splice(0));
  async function call(path, data, token = "tok_test", method = data ? "POST" : "GET") {
    const res = await worker.fetch(new Request("https://relay.test" + path, {
      method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: data ? JSON.stringify(data) : undefined,
    }), env, ctx);
    await flush();
    return { status: res.status, body: await res.json() };
  }
  const schedule = async () => { await worker.scheduled({}, env, ctx); await flush(); };
  const info = await call("/v1/server/info");
  assert.equal(info.status, 200);
  return { sql, env, call, info: info.body, schedule, fetch: request => worker.fetch(request, env, ctx) };
}

async function activeGroup(t, roomKind = "channel") {
  const setupData = await setup(t);
  const { sql, call } = setupData;
  const now = Date.now();
  sql.exec(`
    INSERT INTO users(user_id,account,display_name,password_hash,account_identity_pk_b64,created_at_ms,last_active_at_ms)
      VALUES ('alice','alice','Alice','test','pk',0,${now}), ('bob','bob','Bob','test','pk',0,${now});
    INSERT INTO devices VALUES ('phone','bob','phone','ios','test','{}',0,NULL);
    INSERT INTO sessions VALUES ('tok_test','alice','mac',${now});
  `);
  const created = await call("/v1/rooms", {
    room_kind: roomKind, room_id: "room", group_id: "g", member_user_ids: ["bob"],
  });
  assert.equal(created.status, 200, JSON.stringify(created.body));
  return setupData;
}

const bootstrap = { setup_token: "setup_test", username: "owner", password: "Example12345" };
const msg = { sender_endpoint_id: "alice:mac", ciphertext_b64: "dGVzdA==", epoch: 0 };
const commit = {
  expected_epoch: 0, sender_endpoint_id: "alice:mac", commit_bytes_b64: "dGVzdA==",
  added_user_ids: ["carol"], removed_user_ids: ["bob"],
  welcomes: [{ recipient_endpoint_id: "carol:mac", welcome_bytes_b64: "dGVzdA==" }],
};
const messages = "/v1/groups/g/messages";
const commits = "/v1/groups/g/commits";
const groupState = sql => ({ ...sql.prepare("SELECT current_epoch, next_seq_id FROM mls_groups WHERE group_id='g'").get() });
const members = sql => sql.prepare("SELECT user_id FROM room_members ORDER BY user_id").all().map(x => x.user_id);

test("the Dashboard setup page explains the required D1 binding and bootstrap secret", async () => {
  const worker = loadWorker();
  const get = path => worker.fetch(new Request("https://relay.test" + path), {}, {});
  const page = await (await get("/admin")).text();
  assert.match(page, /<code>DB<\/code>/);
  assert.match(page, /ENVRA_BOOTSTRAP_TOKEN/);
  assert.equal((await get("/v1/server/info")).status, 503);
  assert.equal((await (await get("/health")).json()).has_db, false);
});

test("fresh self-hosted deployments require an operator secret and reject registration", async t => {
  const { call, env, sql, info } = await setup(t);
  assert.equal(info.bootstrap_requires_token, true);
  assert.equal(info.registration_enabled, false);
  assert.equal((await call("/v1/auth/register", {})).status, 403);
  assert.equal((await call("/v1/admin/bootstrap", bootstrap)).status, 503);
  env.ENVRA_BOOTSTRAP_TOKEN = bootstrap.setup_token;
  assert.equal((await call("/v1/admin/bootstrap", { ...bootstrap, setup_token: "wrong" })).status, 401);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM admins").get().n, 0);
  env.ENVRA_MODE = "cloud";
  assert.equal((await call("/v1/server/info")).body.registration_enabled, true);
});

test("only one bootstrap wins, the prior admin session works without the bootstrap secret", async t => {
  const { call, env, sql } = await setup(t);
  env.ENVRA_BOOTSTRAP_TOKEN = bootstrap.setup_token;
  const attempts = await Promise.all(["one", "two"].map(username =>
    call("/v1/admin/bootstrap", { ...bootstrap, username, server_name: username })));
  assert.deepEqual(attempts.map(r => r.status).sort(), [200, 409], JSON.stringify(attempts));
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM admin_sessions").get().n, 1);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM audit_logs").get().n, 1);
  const winner = attempts.find(r => r.status === 200).body;
  delete env.ENVRA_BOOTSTRAP_TOKEN;
  assert.equal((await call("/v1/admin/bootstrap", bootstrap)).status, 409);
  assert.equal((await call("/v1/admin/settings", null, winner.token)).body.server_name, winner.admin.username);
});

test("admin settings clamp oversized legacy and new attachment limits", async t => {
  const { call, sql, env } = await setup(t);
  env.ENVRA_BOOTSTRAP_TOKEN = bootstrap.setup_token;
  const { token } = (await call("/v1/admin/bootstrap", bootstrap)).body;
  sql.exec("INSERT INTO server_settings VALUES ('max_blob_size_mb', '500', 0)");
  assert.equal((await call("/v1/admin/settings", null, token)).body.max_blob_size_mb, 128);
  const res = await call("/v1/admin/settings", { max_blob_size_mb: 200 }, token, "PATCH");
  assert.equal(res.body.max_blob_size_mb, 128);
  assert.equal(sql.prepare("SELECT value FROM server_settings WHERE key='max_blob_size_mb'").get().value, "128");
});

test("reuse of an existing DM returns both canonical IDs and the current epoch", async t => {
  const { call, sql } = await activeGroup(t, "dm");
  // Simulate a pre-upgrade room that has no dm_pairs reservation.
  sql.exec("DELETE FROM dm_pairs; UPDATE mls_groups SET current_epoch=7");
  const res = await call("/v1/rooms", {
    room_kind: "dm", room_id: "other", group_id: "different", member_user_ids: ["bob"],
  });
  assert.equal(res.status, 200);
  assert.deepEqual([res.body.room_id, res.body.group_id, res.body.current_epoch], ["room", "g", 7]);
  assert.equal((await call(commits, { ...commit, expected_epoch: 7 })).status, 400);
});

test("legacy DM reuse prefers app envelopes then creation time and ID", async t => {
  const { sql, call } = await setup(t);
  const now = Date.now();
  sql.exec(`
    INSERT INTO users(user_id,account,display_name,password_hash,account_identity_pk_b64,created_at_ms,last_active_at_ms)
      VALUES ('alice','alice','Alice','test','pk',0,${now}), ('bob','bob','Bob','test','pk',0,${now});
    INSERT INTO sessions VALUES ('tok_alice','alice','mac',${now}), ('tok_bob','bob','phone',${now});
  `);
  // Open the rooms endpoint once to initialize the legacy channel columns.
  assert.equal((await call("/v1/rooms", null, "tok_alice")).status, 200);
  sql.exec(`
    INSERT INTO rooms(room_id,group_id,room_kind,created_by_user_id,created_at_ms,is_system)
      VALUES ('system','s','dm','alice',1,1), ('extra','x','dm','alice',2,0),
             ('z','old','dm','alice',3,0), ('a','new','dm','bob',4,0);
    INSERT INTO mls_groups(group_id,room_id,current_epoch,next_seq_id)
      VALUES ('s','system',1,2), ('x','extra',1,2), ('old','z',2,2), ('new','a',7,2);
    INSERT INTO room_members SELECT room_id,'alice',0 FROM rooms;
    INSERT INTO room_members SELECT room_id,'bob',0 FROM rooms;
    INSERT INTO room_members VALUES ('extra','carol',0);
    INSERT INTO envelopes(envelope_id,group_id,epoch,seq_id,sender_endpoint_id,msg_type,ciphertext_b64,created_at_ms)
      SELECT group_id,group_id,current_epoch,1,'alice:mac',
             CASE WHEN group_id='old' THEN 'commit' ELSE 'app' END,'dGVzdA==',5
      FROM mls_groups;
  `);
  const reuse = async (user, peer) => {
    const res = await call("/v1/rooms", {
      room_kind: "dm", room_id: "unused", group_id: "unused", member_user_ids: [peer], initial_welcome_targets: [],
    }, "tok_" + user);
    assert.equal(res.status, 200);
    return res.body;
  };
  for (const [user, peer] of [["alice", "bob"], ["bob", "alice"]]) {
    const room = await reuse(user, peer);
    assert.deepEqual([room.room_id, room.group_id, room.current_epoch], ["a", "new", 7]);
  }
  sql.exec("UPDATE envelopes SET msg_type = 'app' WHERE group_id = 'old'");
  assert.equal((await reuse("alice", "bob")).room_id, "z");
  sql.exec("UPDATE rooms SET created_at_ms = 3 WHERE room_id = 'a'");
  assert.equal((await reuse("alice", "bob")).room_id, "a");
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM rooms").get().n, 4);
});

test("concurrent opposite DM requests create only one group and one Welcome", async t => {
  const { call, sql } = await activeGroup(t);
  sql.exec(`INSERT INTO sessions VALUES ('tok_bob','bob','phone',${Date.now()})`);
  const create = (peer, token, suffix) => call("/v1/rooms", {
    room_kind: "dm", room_id: "dm_" + suffix, group_id: "group_" + suffix,
    member_user_ids: [peer],
    initial_welcome_targets: [{ recipient_endpoint_id: peer + ":phone", welcome_bytes_b64: "dGVzdA==" }],
  }, token);
  const [a, b] = await Promise.all([create("bob", "tok_test", "a"), create("alice", "tok_bob", "b")]);
  assert.deepEqual([a.status, b.status], [200, 200]);
  assert.equal(a.body.room_id, b.body.room_id);
  assert.equal(a.body.group_id, b.body.group_id);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM rooms WHERE room_kind='dm'").get().n, 1);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM mls_groups WHERE group_id != 'g'").get().n, 1);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM pending_welcomes").get().n, 1);
  assert.deepEqual({ ...sql.prepare("SELECT user_lo,user_hi FROM dm_pairs").get() }, { user_lo: "alice", user_hi: "bob" });
});

test("a lost DM creation race rolls back the losing group and returns the winner", async t => {
  const { call, sql, env } = await activeGroup(t);
  env.DB.beforeBatch = () => {
    delete env.DB.beforeBatch;
    sql.exec(`
      INSERT INTO rooms(room_id,group_id,room_kind,created_by_user_id,created_at_ms) VALUES ('winner','w','dm','bob',1);
      INSERT INTO mls_groups VALUES ('w','winner',2,1,NULL);
      INSERT INTO room_members VALUES ('winner','alice',1), ('winner','bob',1);
      INSERT INTO dm_pairs VALUES ('alice','bob','winner');
    `);
  };
  const result = await call("/v1/rooms", {
    room_kind: "dm", room_id: "loser", group_id: "l", member_user_ids: ["bob"],
  });
  assert.equal(result.status, 200);
  assert.equal(result.body.room_id, "winner");
  assert.equal(result.body.current_epoch, 2);
  assert.equal(sql.prepare("SELECT room_id FROM rooms WHERE room_id='loser'").get(), undefined);
  assert.equal(sql.prepare("SELECT group_id FROM mls_groups WHERE group_id='l'").get(), undefined);
});

test("both member removal paths require the owner, including when ownership changes before commit", async t => {
  const { call, sql, env } = await activeGroup(t);
  sql.exec("UPDATE rooms SET created_by_user_id='bob'");
  assert.equal((await call("/v1/rooms/room/members/remove", { user_id: "bob" })).status, 403);
  assert.equal((await call(commits, commit)).status, 403);
  sql.exec("UPDATE rooms SET created_by_user_id='alice', is_system=1");
  assert.equal((await call(commits, commit)).status, 403);
  sql.exec("UPDATE rooms SET is_system=0");
  assert.equal((await call(commits, { ...commit, removed_user_ids: ["alice"] })).status, 400);
  env.DB.beforeBatch = () => sql.exec("UPDATE rooms SET created_by_user_id='bob'");
  assert.equal((await call(commits, commit)).status, 409);
  assert.deepEqual(members(sql), ["alice", "bob"]);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
});

test("list_rooms reports the latest stored sequence even with a legacy reservation gap", async t => {
  const { call, sql } = await activeGroup(t);
  assert.equal((await call("/v1/rooms")).body[0].latest_seq_id, 0);
  await call(messages, msg);
  sql.exec("UPDATE mls_groups SET next_seq_id=3");
  assert.equal((await call("/v1/rooms")).body[0].latest_seq_id, 1);
});

test("list_rooms flags the same actionable requests as join-requests", async t => {
  const { call, sql } = await activeGroup(t);
  sql.exec("INSERT INTO channel_join_requests VALUES ('join', 'room', 'bob', NULL, 'test', NULL, 'pending', 0, 0)");
  for (const status of ["pending", "auto_approved", "approved", "rejected"]) {
    sql.prepare("UPDATE channel_join_requests SET status = ?").run(status);
    const listed = (await call("/v1/rooms/room/join-requests")).body;
    const flag = (await call("/v1/rooms")).body[0].has_join_requests;
    assert.equal(flag, listed.length > 0);
    assert.equal(flag, ["pending", "auto_approved"].includes(status));
  }
});

test("concurrent requests can claim a device KeyPackage at most once", async t => {
  const { call, sql } = await activeGroup(t);
  sql.exec("INSERT INTO mls_key_packages VALUES ('kp', 'bob', 'bob:phone', 'test', NULL, 1)");
  const results = await Promise.all([1, 2].map(() => call("/v1/key-packages/claim", { user_ids: ["bob"] })));
  assert.deepEqual(results.flatMap(r => r.body.packages.map(p => p.kp_id)), ["kp"]);
});

test("messages, commits and welcomes use a single monotonic sequence", async t => {
  const { call, sql } = await activeGroup(t);
  const first = await call(messages, msg);
  const second = await call(commits, commit);
  assert.deepEqual([first.body.envelope.seq_id, second.body.envelope.seq_id, second.body.new_epoch], [1, 2, 1]);
  assert.equal((await call(messages, msg)).status, 409);
  assert.equal((await call(messages, { ...msg, epoch: 1 })).body.envelope.seq_id, 3);
  assert.deepEqual(groupState(sql), { current_epoch: 1, next_seq_id: 4 });
  assert.deepEqual(members(sql), ["alice", "carol"]);
  assert.equal(sql.prepare("SELECT epoch FROM pending_welcomes").get().epoch, 1);
});

test("a failed Welcome rolls back the commit, counters, members and envelope", async t => {
  const { call, sql } = await activeGroup(t);
  sql.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON pending_welcomes BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END");
  assert.equal((await call(commits, commit)).status, 500);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
  assert.deepEqual(members(sql), ["alice", "bob"]);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 0);
  assert.equal((await call(messages, msg)).body.envelope.seq_id, 1);
});

test("lost epoch race leaves no members, welcomes or counter changes from the losing commit", async t => {
  const { call, sql, env } = await activeGroup(t);
  env.DB.beforeBatch = () => {
    sql.exec("UPDATE mls_groups SET current_epoch=1, next_seq_id=2");
    delete env.DB.beforeBatch;
  };
  assert.equal((await call(commits, commit)).status, 409);
  assert.deepEqual(groupState(sql), { current_epoch: 1, next_seq_id: 2 });
  assert.deepEqual(members(sql), ["alice", "bob"]);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM pending_welcomes").get().n, 0);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 0);
});

test("message retention is opt-in, independent from blobs and preserves MLS commits", async t => {
  const { call, sql, env, schedule } = await activeGroup(t);
  env.ENVRA_BOOTSTRAP_TOKEN = bootstrap.setup_token;
  const { token } = (await call("/v1/admin/bootstrap", bootstrap)).body;
  const patch = days => call("/v1/admin/settings", { message_retention_days: days }, token, "PATCH");
  await call(messages, msg);
  await call(commits, commit);
  sql.exec("UPDATE envelopes SET created_at_ms=0");
  await schedule();
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 2);
  assert.equal((await patch(-1)).status, 400);
  assert.equal((await patch(30)).body.message_retention_days, 30);
  await schedule();
  assert.deepEqual(sql.prepare("SELECT msg_type FROM envelopes").all().map(x => x.msg_type), ["commit"]);
});

const rekeyPath = "/v1/rooms/room/rekey";
const systemRekeyPath = "/v1/rooms/room/system-rekey";
const rekey = {
  expected_group_id: "g", expected_epoch: 0, group_id: "replacement",
  member_user_ids: ["alice", "bob"],
  initial_welcome_targets: [{ recipient_endpoint_id: "bob:phone", welcome_bytes_b64: "dGVzdA==" }],
};

const removeBob = { ...commit, added_user_ids: [], welcomes: [] };
const leavePath = "/v1/rooms/room/leave";
const removePath = "/v1/rooms/room/members/remove";
const pending = async (call, token) => (await call("/v1/rooms", null, token)).body[0].pending_removal_user_ids;
function addSessions(sql) {
  sql.exec(`INSERT INTO sessions VALUES ('tok_bob','bob','phone',${Date.now()});
    INSERT INTO users(user_id,account,display_name,password_hash,account_identity_pk_b64,created_at_ms,last_active_at_ms)
      VALUES ('carol','carol','Carol','test','pk',0,${Date.now()});
    INSERT INTO sessions VALUES ('tok_carol','carol','mac',${Date.now()});
    INSERT INTO room_members VALUES ('room','carol',9999999999999);
    INSERT INTO pending_welcomes VALUES ('w','g','room','channel','bob:phone','bob','alice:mac','welcome',0,NULL,0)`);
}

test("leaving revokes access immediately and freezes writes until a surviving device commits the exact removal", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  assert.equal((await call(leavePath, {}, "tok_bob")).status, 200);
  assert.deepEqual(members(sql), ["alice", "carol"]);
  assert.deepEqual(await pending(call), ["bob"]);
  assert.deepEqual((await call("/v1/welcomes", null, "tok_bob")).body, []);
  assert.equal((await call("/v1/groups/g/envelopes", null, "tok_bob")).status, 403);
  assert.equal((await call(commits, removeBob, "tok_bob")).status, 403);
  assert.equal((await call(commits, { ...removeBob, sender_endpoint_id: "bob:phone" })).status, 403);
  assert.equal((await call(commits, { ...removeBob, commit_bytes_b64: "" })).status, 400);
  assert.equal((await call(commits, { ...removeBob, commit_bytes_b64: "&&&" })).status, 400);
  assert.equal((await call(messages, msg)).status, 409);
  assert.equal((await call(rekeyPath, { ...rekey, member_user_ids: ["alice", "carol"], initial_welcome_targets: [] })).status, 409);
  for (const body of [
    { ...removeBob, removed_user_ids: [] }, { ...removeBob, removed_user_ids: ["carol"] },
    { ...removeBob, added_user_ids: ["bob"] }, { ...removeBob, welcomes: commit.welcomes },
    { ...removeBob, expected_epoch: 1 }
  ]) assert.equal((await call(commits, body)).status, 409);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
  const result = await call(commits, { ...removeBob, sender_endpoint_id: "carol:mac" }, "tok_carol");
  assert.equal(result.status, 200, JSON.stringify(result.body));
  assert.deepEqual(await pending(call), []);
  const stale = await call(commits, { ...removeBob, sender_endpoint_id: "carol:mac" }, "tok_carol");
  assert.equal(stale.status, 409);
  assert.equal(stale.body.error, "epoch_mismatch");
  assert.equal((await call(messages, msg)).status, 409);
  assert.equal((await call(messages, { ...msg, epoch: 1 })).status, 200);
  assert.equal((await call(commits, { ...removeBob, expected_epoch: 1 })).status, 403);
});

test("legacy removal, owner succession, and last-member cleanup preserve the pending set", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  assert.equal((await call(removePath, { user_id: "bob" })).status, 200);
  assert.deepEqual(await pending(call), ["bob"]);
  assert.equal((await call(leavePath, {})).status, 200);
  assert.equal(sql.prepare("SELECT created_by_user_id FROM rooms").get().created_by_user_id, "carol");
  assert.deepEqual((await pending(call, "tok_carol")).sort(), ["alice", "bob"]);
  assert.equal((await call(commits, { ...removeBob, sender_endpoint_id: "carol:mac" }, "tok_carol")).status, 409);
  assert.equal((await call(leavePath, {}, "tok_carol")).status, 200);
  for (const table of ["rooms", "room_members", "mls_groups", "pending_mls_removals", "pending_welcomes"]) {
    assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM " + table).get().n, 0);
  }
});

test("a failing removal or commit cannot partially clear membership, Welcomes or key-rotation barriers", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  sql.exec("CREATE TRIGGER fail_welcome_delete BEFORE DELETE ON pending_welcomes BEGIN SELECT RAISE(ABORT, 'simulated failure'); END");
  assert.equal((await call(leavePath, {}, "tok_bob")).status, 500);
  assert.deepEqual(members(sql), ["alice", "bob", "carol"]);
  assert.deepEqual(await pending(call), []);
  sql.exec("DROP TRIGGER fail_welcome_delete");
  assert.equal((await call(leavePath, {}, "tok_bob")).status, 200);
  sql.exec("CREATE TRIGGER fail_rotation BEFORE DELETE ON pending_mls_removals BEGIN SELECT RAISE(ABORT, 'simulated failure'); END");
  assert.equal((await call(commits, removeBob)).status, 500);
  assert.deepEqual(await pending(call), ["bob"]);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 0);
  assert.equal((await call(messages, msg)).status, 409);
});

test("a departure racing a message or a second departure racing a commit is checked within D1 batch", async t => {
  const { call, sql, env } = await activeGroup(t);
  addSessions(sql);
  const race = uid => {
    env.DB.beforeBatch = () => {
      delete env.DB.beforeBatch;
      sql.prepare("DELETE FROM room_members WHERE user_id=?").run(uid);
      sql.prepare("INSERT INTO pending_mls_removals(group_id,user_id) VALUES ('g',?)").run(uid);
    };
  };
  race("bob");
  assert.equal((await call(messages, msg)).status, 409);
  race("carol");
  assert.equal((await call(commits, removeBob)).status, 409);
  assert.deepEqual((await pending(call)).sort(), ["bob", "carol"]);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
  assert.equal((await call(commits, { ...removeBob, removed_user_ids: ["carol", "bob"] })).status, 200);
  assert.deepEqual(await pending(call), []);
});

test("auth changes before legacy operations cannot revoke, dissolve or restore stale membership", async t => {
  const { call, sql, env } = await activeGroup(t);
  addSessions(sql);
  const changeOwner = () => {
    delete env.DB.beforeBatch;
    sql.exec("UPDATE rooms SET created_by_user_id='carol'");
  };
  env.DB.beforeBatch = changeOwner;
  assert.equal((await call(removePath, { user_id: "bob" })).status, 409);
  assert.deepEqual(members(sql), ["alice", "bob", "carol"]);
  assert.deepEqual(await pending(call), []);
  sql.exec("UPDATE rooms SET created_by_user_id='alice'");
  env.DB.beforeBatch = changeOwner;
  assert.equal((await call("/v1/rooms/room", null, "tok_test", "DELETE")).status, 409);
  assert.deepEqual(members(sql), ["alice", "bob", "carol"]);
  env.DB.beforeBatch = () => {
    delete env.DB.beforeBatch;
    sql.exec("DELETE FROM room_members WHERE user_id='bob'; INSERT INTO pending_mls_removals VALUES ('g','bob')");
  };
  assert.equal((await call(rekeyPath, { ...rekey, member_user_ids: ["alice", "bob", "carol"] })).status, 409);
  assert.deepEqual(members(sql), ["alice", "carol"]);
  assert.deepEqual(await pending(call), ["bob"]);
  assert.equal((await call("/v1/rooms/room", null, "tok_carol", "DELETE")).status, 200);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM pending_mls_removals").get().n, 0);
});

test("removing a human also revokes enrolled bot endpoints without trusting arbitrary claimed ids", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  const claim = { room_id: "room", group_id: "g", claim_code: "one123", bot_id: "agt_valid" };
  assert.equal((await call("/v1/bot-claims", { ...claim, bot_id: "alice" }, "tok_bob")).status, 400);
  assert.equal((await call("/v1/bot-claims", claim, "tok_bob")).status, 200);
  assert.equal((await call("/v1/bot-claims", { ...claim, claim_code: "two123" })).status, 409);
  assert.equal((await call("/v1/bot-claims", { ...claim, bot_id: "agt_other" })).status, 409);
  sql.exec(`
    INSERT INTO bot_relay_tokens VALUES ('btok_live','agt_valid','bdev','bob','room','g',0,NULL);
    INSERT INTO bot_relay_tokens VALUES ('btok_bad','alice','bdev','bob','room','g',0,NULL);
    INSERT INTO bot_relay_tokens VALUES ('btok_other','agt_other','bdev','alice','room','g',0,NULL);
    INSERT INTO pending_welcomes VALUES ('bot','g','room','channel','agt_valid:bdev','agt_valid','bob:phone','welcome',0,NULL,0);
    INSERT INTO channel_join_requests VALUES ('join', 'room', 'bob', NULL, 'test', NULL, 'auto_approved', 0, 0)`);
  assert.equal((await call(commits, removeBob)).status, 200);
  assert.deepEqual(await pending(call), ["agt_valid"]);
  assert.equal((await call("/v1/groups/g/envelopes", null, "btok_live")).status, 401);
  assert.equal((await call(messages, { ...msg, epoch: 1 })).status, 409);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM bot_claims").get().n, 0);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM pending_welcomes").get().n, 0);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM channel_join_requests").get().n, 0);
  assert.equal((await call(commits, { ...removeBob, expected_epoch: 1, removed_user_ids: ["agt_valid"] })).status, 200);
  assert.equal((await call(messages, { ...msg, epoch: 2 })).status, 200);
  assert.equal((await call("/v1/groups/g/envelopes", null, "btok_other")).status, 200);
});

test("a stale invite or a Welcome alone cannot grant access after a removal", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  const welcome = { recipient_endpoint_id: "bob:phone", welcome_bytes_b64: "dGVzdA==" };
  assert.equal((await call(commits, { ...removeBob, welcomes: [welcome] })).status, 403);
  assert.equal((await call(commits, removeBob)).status, 200);
  const stale = { ...removeBob, expected_epoch: 1, sender_endpoint_id: "carol:mac", welcomes: [welcome], removed_user_ids: [] };
  assert.notEqual((await call(commits, stale, "tok_carol")).status, 200);
  assert.notEqual((await call(commits, { ...stale, added_user_ids: ["bob"] }, "tok_carol")).status, 200);
  assert.deepEqual(members(sql), ["alice", "carol"]);
  assert.deepEqual(groupState(sql), { current_epoch: 1, next_seq_id: 2 });
  sql.exec("INSERT INTO channel_join_requests VALUES ('join', 'room', 'bob', NULL, 'test', NULL, 'auto_approved', 0, 0)");
  assert.equal((await call(commits, { ...stale, added_user_ids: ["bob"] }, "tok_carol")).status, 200);
});

test("removal metadata survives pull, WebSocket and epoch conflict, and follows envelope lifetime", async t => {
  const { sql, call, env } = await activeGroup(t);
  const frames = [];
  env.USER_HUB = {
    idFromName: id => id,
    get: id => ({ fetch: async (_url, init) => frames.push([id, JSON.parse(init.body)]) }),
  };
  assert.equal((await call(messages, msg)).status, 200);
  frames.length = 0;
  const response = await call(commits, removeBob);
  assert.equal(response.status, 200);
  assert.deepEqual(response.body.envelope.removed_user_ids, ["bob"]);
  assert.deepEqual(frames, [["alice", { type: "envelope", envelope: response.body.envelope }]]);
  const pulled = (await call("/v1/groups/g/envelopes")).body;
  assert.equal("removed_user_ids" in pulled[0], false);
  assert.deepEqual(pulled[1], response.body.envelope);
  const stale = await call(commits, removeBob);
  assert.equal(stale.status, 409);
  assert.deepEqual(stale.body.missing_envelopes, [response.body.envelope]);
  assert.equal((await call("/v1/rooms/room", null, "tok_test", "DELETE")).status, 200);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM mls_commit_removals").get().n, 0);
});

test("a failure to persist removal metadata rolls back the epoch and keeps the room frozen", async t => {
  const { sql, call } = await activeGroup(t);
  assert.equal((await call(removePath, { user_id: "bob" })).status, 200);
  sql.exec("CREATE TRIGGER fail_metadata BEFORE INSERT ON mls_commit_removals BEGIN SELECT RAISE(ABORT, 'simulated failure'); END");
  assert.equal((await call(commits, removeBob)).status, 500);
  assert.deepEqual(await pending(call), ["bob"]);
  assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 1 });
  assert.equal((await call("/v1/groups/g/envelopes")).body.length, 0);
});

for (const path of [rekeyPath, systemRekeyPath]) {
  test(`${path} requires the current group and epoch and cannot replace the group twice`, async t => {
    const { call, sql } = await activeGroup(t);
    if (path === systemRekeyPath) {
      sql.exec("UPDATE rooms SET is_system=1; DELETE FROM room_members WHERE user_id='bob'");
    }
    assert.equal((await call(messages, msg)).status, 200);
    for (const change of [
      { expected_group_id: undefined }, { expected_epoch: undefined }, { expected_epoch: "0" },
      { expected_group_id: "old" }, { expected_epoch: 1 }, { group_id: "g" }, { group_id: "" },
    ]) {
      const result = await call(path, { ...rekey, ...change });
      assert.equal(result.status, 409, JSON.stringify({ change, result }));
    }
    assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 1);
    assert.deepEqual(groupState(sql), { current_epoch: 0, next_seq_id: 2 });
    const invalid = { ...rekey, initial_welcome_targets: commit.welcomes };
    assert.equal((await call(path, invalid)).status, 409);
    assert.equal((await call(path, rekey)).status, 200);
    assert.equal((await call(messages.replace("/g/", "/replacement/"), { ...msg, epoch: 1 })).status, 200);
    assert.equal((await call(path, { ...rekey, group_id: "stale" })).status, 409);
    assert.equal(sql.prepare("SELECT group_id FROM rooms").get().group_id, "replacement");
    assert.equal(sql.prepare("SELECT group_id FROM envelopes").get().group_id, "replacement");
    assert.equal(sql.prepare("SELECT group_id FROM pending_welcomes").get().group_id, "replacement");
  });

  test(`${path} rechecks epoch inside the write batch before deleting anything`, async t => {
    const { call, sql, env } = await activeGroup(t);
    if (path === systemRekeyPath) {
      sql.exec("UPDATE rooms SET is_system=1; DELETE FROM room_members WHERE user_id='bob'");
    }
    env.DB.beforeBatch = () => {
      delete env.DB.beforeBatch;
      sql.exec(`
        UPDATE mls_groups SET current_epoch=1, next_seq_id=2;
        INSERT INTO envelopes VALUES ('won','g',1,1,'alice:mac','commit','test',0);
        INSERT INTO pending_welcomes VALUES ('won','g','room','channel','alice:phone','alice','alice:mac','test',1,NULL,0)`);
    };
    assert.equal((await call(path, rekey)).status, 409);
    assert.deepEqual(groupState(sql), { current_epoch: 1, next_seq_id: 2 });
    assert.equal(sql.prepare("SELECT envelope_id FROM envelopes").get().envelope_id, "won");
    assert.equal(sql.prepare("SELECT welcome_id FROM pending_welcomes").get().welcome_id, "won");
    sql.exec("DELETE FROM mls_groups");
    assert.equal((await call(path, rekey)).status, 409);
    assert.equal(sql.prepare("SELECT envelope_id FROM envelopes").get().envelope_id, "won");
  });
}

test("a rekey built before a completed removal must not carry the former member or their Welcome", async t => {
  const { call, sql } = await activeGroup(t);
  addSessions(sql);
  assert.equal((await call(commits, removeBob)).status, 200);
  const fresh = { ...rekey, expected_epoch: 1, member_user_ids: ["carol", "alice"], initial_welcome_targets: [] };
  assert.equal((await call(rekeyPath, { ...fresh, member_user_ids: ["carol", "alice", "bob"] })).status, 409);
  assert.equal((await call(rekeyPath, { ...fresh, member_user_ids: ["alice"] })).status, 409);
  assert.equal((await call(rekeyPath, { ...fresh, member_user_ids: ["alice", "alice", "carol"] })).status, 409);
  for (const endpoint of ["bob:phone", "carol:", ":phone", "carol:phone:extra"]) {
    const invalid = { ...fresh, initial_welcome_targets: [{ recipient_endpoint_id: endpoint, welcome_bytes_b64: "dGVzdA==" }] };
    assert.equal((await call(rekeyPath, invalid)).status, 409);
  }
  assert.equal((await call(rekeyPath, fresh, "tok_bob")).status, 403);
  assert.deepEqual(groupState(sql), { current_epoch: 1, next_seq_id: 2 });
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 1);
  assert.equal((await call(rekeyPath, fresh)).status, 200);
  assert.deepEqual(members(sql), ["alice", "carol"]);
});

function blobRequest(path, body, headers = {}) {
  return new Request("https://relay.test/v1/blobs" + path, {
    method: body == null ? "GET" : "POST",
    headers: { authorization: "Bearer tok_test", ...headers },
    body, duplex: "half",
  });
}

function splitBody(data, chunkSize) {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset >= data.length) return controller.close();
      controller.enqueue(data.subarray(offset, offset + chunkSize));
      offset += chunkSize;
    },
  });
}

// The Rust integration test reads this exact file. Signatures and ciphertext are
// opaque to the Relay, which only binds the authenticated account and device.
test("shared Relay contract: login, device endorsement and binary/legacy blobs", async t => {
  const vectors = JSON.parse(readFileSync(
    new URL("../../../crates/envra-server/tests/relay_contract.json", import.meta.url), "utf8",
  ));
  const { fetch, env, sql } = await setup(t);
  env.ENVRA_MODE = "cloud";
  sql.exec("INSERT OR REPLACE INTO server_settings VALUES ('max_blob_size_mb', '1', 0)");
  const request = ({ path, token, json, raw_b64, header_sha256, byte_count }) => {
    const headers = {};
    if (token) headers.Authorization = "Bearer " + token;
    if (header_sha256) headers["X-Blob-Sha256"] = header_sha256;
    let body;
    if (json) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(json);
    } else if (raw_b64 !== undefined || byte_count) {
      headers["Content-Type"] = "application/octet-stream";
      body = byte_count ? Buffer.alloc(byte_count) : Buffer.from(raw_b64, "base64");
    }
    return fetch(new Request("https://relay.test" + path, {
      method: body === undefined ? "GET" : "POST", headers, body,
    }));
  };
  async function checkError(input, expected) {
    const response = await request(input);
    assert.equal(response.status, expected.status, input.path);
    const { error, ...rest } = await response.json();
    assert.ok(typeof error === "string" && error.length > 0);
    assert.deepEqual(rest, { code: expected.code });
    return error;
  }
  async function success(input) {
    const response = await request(input);
    assert.equal(response.status, 200, input.path);
    return response.json();
  }

  for (const v of vectors.authorization_failures) await checkError(v, v);
  const registration = await success({ path: "/v1/auth/register", json: vectors.account });
  const errors = [];
  const login = json => ({ path: "/v1/auth/login", json: { ...vectors.account, ...json } });
  for (const v of vectors.login_failures) errors.push(await checkError(login(v.override), v));
  assert.equal(new Set(errors).size, 1, "unknown account and wrong password must look alike");
  const { user_id, token, ...account } = await success(login({ account_identity_pk_b64: "b3RoZXI=" }));
  assert.deepEqual(account, vectors.auth_response);
  assert.equal(user_id, registration.user_id);
  assert.ok(token && token !== registration.token);

  const cert = { ...vectors.certificate, user_id };
  const upload = device_cert => ({
    path: "/v1/key-packages", token,
    json: { endpoint_id: user_id + ":" + cert.device_id, key_packages_b64: [], device_cert },
  });
  await checkError(upload({ ...cert, device_id: "other" }), vectors.invalid_subject);
  await checkError(upload({ ...cert, user_id: "other" }), vectors.invalid_subject);
  assert.deepEqual(await success(upload(cert)), vectors.certificate_only_upload);
  assert.deepEqual(await success({ path: "/v1/users/" + user_id + "/devices", token }), [{
    user_id, device_id: cert.device_id, platform: vectors.account.platform,
    device_mls_sig_pk_b64: cert.device_mls_sig_pk_b64, device_cert: cert,
  }]);

  for (const v of vectors.uploads) {
    const { blob_id, ...metadata } = await success({ ...v, token });
    assert.deepEqual(metadata, v.response);
    const path = "/v1/blobs/" + blob_id;
    const raw = await request({ path: path + "/raw", token });
    assert.equal(raw.status, 200);
    assert.equal(raw.headers.get("Content-Type"), "application/octet-stream");
    assert.equal(raw.headers.get("X-Blob-Sha256"), v.response.sha256);
    assert.equal(Buffer.from(await raw.arrayBuffer()).toString("base64"), v.download_b64);
    assert.deepEqual(await success({ path, token }), { ...v.response, blob_id, ciphertext_b64: v.download_b64 });
  }
  for (const v of vectors.blob_failures) await checkError({ ...v, token }, v);
  sql.prepare("UPDATE users SET is_disabled = 1 WHERE user_id = ?").run(user_id);
  await checkError(login({}), vectors.disabled_login);
});

test("binary and JSON uploads stream through D1 and legacy chunk rows remain readable", async t => {
  const { sql, fetch } = await activeGroup(t);
  const data = Buffer.alloc(3 * 1024 * 1024 + 5, 219);
  const raw = blobRequest("/raw", splitBody(data, 25471), { "X-Blob-Sha256": "ciphertext" });
  raw.arrayBuffer = () => assert.fail("raw handler must not buffer the request");
  const uploaded = await fetch(raw);
  assert.equal(uploaded.status, 200);
  const blob = await uploaded.json();
  assert.equal(blob.ciphertext_size, data.length);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM blob_chunks").get().n, 5);
  const response = await fetch(blobRequest("/" + blob.blob_id + "/raw"));
  assert.equal(response.headers.get("X-Blob-Sha256"), "ciphertext");
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), data);
  const json = await (await fetch(blobRequest("/" + blob.blob_id))).json();
  assert.equal(json.ciphertext_b64, data.toString("base64"));
  sql.prepare("UPDATE blobs SET ciphertext_size=? WHERE blob_id=?").run(json.ciphertext_b64.length, blob.blob_id);
  const previous = await fetch(blobRequest("/" + blob.blob_id + "/raw"));
  assert.deepEqual(Buffer.from(await previous.arrayBuffer()), data);

  const small = Buffer.from([255, 127, 0, 1]);
  const payload = JSON.stringify({ ciphertext_b64: small.toString("base64"), sha256: "opaque" }).replaceAll("/", "\\/");
  const legacy = blobRequest("", splitBody(Buffer.from(payload), 1));
  legacy.json = () => assert.fail("JSON handler must not buffer the request");
  const fromJSON = await (await fetch(legacy)).json();
  assert.equal(fromJSON.ciphertext_size, small.length);
  const binary = await fetch(blobRequest("/" + fromJSON.blob_id + "/raw"));
  assert.deepEqual(Buffer.from(await binary.arrayBuffer()), small);
});

test("blob size is enforced without Content-Length and staged D1 chunks are removed on error", async t => {
  const { sql, fetch } = await activeGroup(t);
  sql.exec("INSERT OR REPLACE INTO server_settings VALUES ('max_blob_size_mb', '3', 0)");
  const data = Buffer.alloc(3 * 1024 * 1024 + 1, 12);
  for (const req of [
    blobRequest("/raw", splitBody(data, 65536)),
    blobRequest("/raw", "x", { "Content-Length": String(data.length) }),
    blobRequest("", JSON.stringify({ sha256: "a", ciphertext_b64: data.toString("base64") })),
  ]) {
    const res = await fetch(req);
    assert.equal(res.status, 413);
    assert.equal((await res.json()).code, "payload_too_large");
  }
  for (const req of [blobRequest("/raw", ""), blobRequest("", '{"sha256":"a","ciphertext_b64":"YQ==YQ=="}')]) {
    assert.equal((await fetch(req)).status, 400);
  }
  sql.exec("CREATE TRIGGER fail BEFORE INSERT ON blobs BEGIN SELECT RAISE(ABORT,'disk full'); END");
  assert.equal((await fetch(blobRequest("/raw", data.subarray(0, data.length - 1)))).status, 500);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM blobs").get().n, 0);
  assert.equal(sql.prepare("SELECT COUNT(*) AS n FROM blob_chunks").get().n, 0);
});

test("R2 multipart streaming, abort and rollback when the final quota check fails", async t => {
  const { env, sql, fetch } = await activeGroup(t);
  const data = Buffer.alloc(5 * 1024 * 1024 + 5, 47);
  const objects = new Map();
  let aborts = 0;
  const writes = [];
  env.BLOBS_R2 = {
    async createMultipartUpload(key) {
      const chunks = [];
      return {
        async uploadPart(partNumber, part) {
          writes.push(part.length);
          chunks.push(Buffer.from(part));
          return { partNumber, etag: String(partNumber) };
        },
        async complete() { objects.set(key, Buffer.concat(chunks)); },
        async abort() { aborts++; },
      };
    },
    async get(key) { return { body: splitBody(objects.get(key), 25001) }; },
    async put(key, value) {
      objects.set(key, Buffer.from(value));
      // A competing upload used the remaining bytes before publication.
      sql.exec("INSERT INTO blobs VALUES ('competitor','alice','sha',10485760,'__r2__',0)");
    },
    async delete(key) { objects.delete(key); },
  };
  const uploaded = await (await fetch(blobRequest("/raw", splitBody(data, 30133)))).json();
  assert.deepEqual(writes, [5 * 1024 * 1024, 5]);
  const response = await fetch(blobRequest("/" + uploaded.blob_id));
  assert.equal((await response.json()).ciphertext_b64, data.toString("base64"));
  sql.exec("INSERT OR REPLACE INTO server_settings VALUES ('max_blob_size_mb', '5', 0)");
  const tooBig = await fetch(blobRequest("/raw", splitBody(data, 65536)));
  assert.equal(tooBig.status, 413);
  assert.equal(aborts, 1);
  sql.exec("INSERT OR REPLACE INTO server_settings VALUES ('user_storage_quota_mb', '10', 0)");
  const denied = await fetch(blobRequest("/raw", Buffer.from("new ciphertext")));
  assert.equal(denied.status, 403);
  assert.deepEqual([...objects.keys()], ["blobs/" + uploaded.blob_id]);
});

const register = "/v1/devices/push";
const subscription = {
  token: "01AB".repeat(16), language: "zh", environment: "sandbox", muted_room_ids: [],
};
const alertMessage = { ...msg, push: { mention_user_ids: [] } };

async function pushGroup(t, kind = "channel") {
  const setupData = await activeGroup(t, kind);
  const { sql } = setupData;
  const now = Date.now();
  sql.exec(`
    INSERT INTO devices VALUES ('mac','alice','mac','macos','test','{}',0,NULL);
    INSERT INTO devices VALUES ('tablet','bob','tablet','ios','test','{}',0,NULL);
    INSERT INTO sessions VALUES ('tok_phone','bob','phone',${now}), ('tok_tablet','bob','tablet',${now});
    INSERT INTO bot_relay_tokens VALUES ('btok_live','agt_valid','bdev','alice','room','g',0,NULL);
  `);

  // Use unique, disposable test keys and intercept every outbound request.
  const requests = [];
  const apple = { reply: () => new Response(null, { status: 200 }) };
  t.mock.method(globalThis, "fetch", async (url, options) => {
    requests.push({ url, ...options, payload: JSON.parse(options.body) });
    return apple.reply(url);
  });
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]
  );
  const key = Buffer.from(await crypto.subtle.exportKey("pkcs8", privateKey)).toString("base64");
  const pem = `-----BEGIN PRIVATE KEY-----\n${key}\n-----END PRIVATE KEY-----\n`;
  const keys = {
    ENVRA_APNS_TEAM_ID: "TEAMTEST01",
    ENVRA_APNS_SANDBOX_KEY_ID: "SANDBOX001",
    ENVRA_APNS_SANDBOX_PRIVATE_KEY: pem.replaceAll("\n", "\\n"),
    ENVRA_APNS_KEY_ID: "PRODTEST01",
    ENVRA_APNS_PRIVATE_KEY: pem,
  };
  return { ...setupData, apple, keys, requests, publicKey };
}

test("push registration is scoped to the live human device, supported environment and current session", async t => {
  const { sql, env, call, keys, info } = await pushGroup(t);
  const put = (input, token = "tok_phone") => call(register, input, token, "PUT");
  assert.deepEqual(info.apns_environments, []);
  assert.equal((await put(subscription)).status, 503);
  assert.equal((await put(subscription, "unknown")).status, 401);
  assert.equal((await put(subscription, "btok_live")).status, 403);
  assert.equal((await call(register, null, "btok_live", "DELETE")).status, 403);
  Object.assign(env, keys, { ENVRA_APNS_SANDBOX_PRIVATE_KEY: "broken key" });
  assert.deepEqual((await call("/v1/server/info")).body.apns_environments, ["production"]);
  assert.equal((await put(subscription)).body.code, "apns_unavailable");
  Object.assign(env, keys);
  assert.deepEqual((await call("/v1/server/info")).body.apns_environments, ["sandbox", "production"]);
  for (const invalid of [
    { token: "00" }, { token: "0".repeat(63) }, { token: "f".repeat(514) }, { token: "g".repeat(64) },
    { language: "fr" }, { environment: "test" }, { muted_room_ids: "room" },
    { muted_room_ids: ["bad\n"] }, { muted_room_ids: Array(4097).fill("r") },
  ]) {
    const res = await put({ ...subscription, ...invalid });
    assert.equal(res.status, 400);
    assert.ok(!JSON.stringify(res.body).includes(subscription.token));
  }
  assert.equal(sql.prepare("SELECT count(*) AS n FROM push_tokens").get().n, 0);
  assert.deepEqual(await put({
    ...subscription, device_id: "mac", user_id: "alice", muted_room_ids: ["room", "room"]
  }), { status: 200, body: { ok: true } });
  const row = sql.prepare("SELECT * FROM push_tokens").get();
  assert.equal(row.device_id, "phone");
  assert.equal(row.user_id, "bob");
  assert.equal(row.token, subscription.token.toLowerCase());
  assert.match(row.session_hash, /^sha256:[0-9a-f]{64}$/);
  assert.equal(row.muted_room_ids, '["room"]');

  // A new owner of this token receives a unique registration. The previous
  // session's late opt-out must not remove that registration.
  assert.equal((await put(subscription, "tok_test")).status, 200);
  assert.deepEqual(await call(register, null, "tok_phone", "DELETE"), { status: 200, body: { ok: true } });
  assert.deepEqual(sql.prepare("SELECT device_id FROM push_tokens").all().map(r => r.device_id), ["mac"]);
  assert.equal((await call("/v1/auth/logout", {}, "tok_test")).status, 200);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM push_tokens").get().n, 0);
  assert.equal((await put(subscription)).status, 200);
  delete env.ENVRA_APNS_SANDBOX_PRIVATE_KEY;
  assert.equal((await call(register, null, "tok_phone", "DELETE")).status, 200);
  assert.equal(sql.prepare("SELECT count(*) AS n FROM push_tokens").get().n, 0);
});

test("APNs alerts use only generic text in the current device language", async t => {
  const { call, env, keys, requests } = await pushGroup(t);
  Object.assign(env, keys);
  for (const language of ["en", "zh", "zh-Hant", "ja", "ko", "es"]) {
    assert.equal((await call(register, { ...subscription, language }, "tok_phone", "PUT")).status, 200);
    assert.equal((await call(messages, alertMessage)).status, 200);
    assert.equal(requests.length, 1);
    assert.deepEqual(requests.pop().payload.aps.alert, { title: "Envra", body: alerts[language] });
  }
});

test("desktop-hosted agent alerts reach other devices on the owner's account", async t => {
  const { call, env, keys, requests } = await pushGroup(t);
  Object.assign(env, keys);
  assert.equal((await call(register, subscription, "tok_phone", "PUT")).status, 200);
  assert.equal((await call(register, { ...subscription, token: "bc".repeat(32) }, "tok_tablet", "PUT")).status, 200);
  const own = { ...alertMessage, sender_endpoint_id: "bob:tablet" };
  assert.equal((await call(messages, own, "tok_tablet")).status, 200);
  assert.equal(requests.length, 0);
  assert.equal((await call(messages, { ...own, push: { mention_user_ids: [], agent_reply: true } }, "tok_tablet")).status, 200);
  assert.deepEqual(requests.map(r => r.payload.envra_device_id), ["phone"]);
});

test("only persisted, explicitly eligible messages deliver generic APNs alerts with active device routing and valid ES256", async t => {
  const { call, sql, env, keys, requests, publicKey } = await pushGroup(t);
  Object.assign(env, keys);
  assert.equal((await call(register, subscription, "tok_phone", "PUT")).status, 200);
  assert.equal((await call(register, {
    ...subscription, token: "02".repeat(32), language: "en", environment: "production",
  }, "tok_tablet", "PUT")).status, 200);
  assert.equal((await call(register, {
    ...subscription, token: "03".repeat(32),
  }, "tok_test", "PUT")).status, 200);
  for (const skipped of [
    msg, { ...alertMessage, is_silent: true }, { ...msg, push: {} },
    { ...msg, push: { mention_user_ids: ["bad id"] } },
  ]) assert.equal((await call(messages, skipped)).status, 200);
  assert.equal((await call(messages, { ...alertMessage, epoch: 99 })).status, 409);
  assert.equal(requests.length, 0);

  const accepted = await call(messages, {
    ...msg, push: { mention_user_ids: ["alice", "bob", "unknown"], body: "secret message" },
  });
  assert.equal(accepted.status, 200);
  assert.ok(!("push" in accepted.body.envelope));
  assert.equal(requests.length, 2);
  for (const r of requests) {
    const sandbox = r.payload.envra_device_id === "phone";
    const token = sandbox ? subscription.token.toLowerCase() : "02".repeat(32);
    assert.equal(r.url, `https://api.${sandbox ? "sandbox." : ""}push.apple.com/3/device/${token}`);
    assert.equal(r.redirect, "manual");
    assert.equal(r.method, "POST");
    assert.equal(r.headers["apns-topic"], "app.envra.client");
    assert.equal(r.headers["apns-push-type"], "alert");
    assert.equal(r.headers["apns-priority"], "10");
    assert.deepEqual(r.payload, {
      aps: {
        alert: { title: "Envra", body: sandbox ? alerts.zh : alerts.en },
        category: "ENVRA_MESSAGE", sound: "default", "thread-id": "room",
      },
      envra_room_id: "room", envra_envelope_id: accepted.body.envelope.envelope_id,
      envra_device_id: sandbox ? "phone" : "tablet",
    });
    const [header, claims, signature] = r.headers.authorization.slice("bearer ".length).split(".");
    assert.deepEqual(JSON.parse(Buffer.from(header, "base64url")), {
      alg: "ES256", kid: sandbox ? "SANDBOX001" : "PRODTEST01",
    });
    const parsed = JSON.parse(Buffer.from(claims, "base64url"));
    assert.equal(parsed.iss, "TEAMTEST01");
    assert.ok(Math.abs(Date.now() / 1000 - parsed.iat) < 5);
    assert.ok(await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, publicKey, Buffer.from(signature, "base64url"),
      Buffer.from(header + "." + claims)
    ));
  }
  assert.equal((await call(messages, alertMessage)).status, 200);
  assert.equal(requests.length, 4);
  for (const next of requests.slice(2)) {
    const first = requests.slice(0, 2).find(x => x.url === next.url);
    assert.equal(next.headers.authorization, first.headers.authorization);
  }
  assert.equal((await call("/v1/devices/tablet", null, "tok_phone", "DELETE")).status, 200);
  assert.equal((await call(messages, alertMessage)).status, 200);
  assert.equal(requests.length, 5);
  assert.equal(requests.at(-1).payload.envra_device_id, "phone");
  sql.exec("INSERT INTO user_blocks VALUES ('bob','alice',1)");
  assert.equal((await call(messages, { ...msg, push: { mention_user_ids: ["bob"] } })).status, 200);
  sql.exec("DELETE FROM user_blocks; UPDATE users SET is_disabled=1 WHERE user_id='bob'");
  await call(messages, alertMessage);
  sql.exec("UPDATE users SET is_disabled=0; UPDATE devices SET revoked_at_ms=1 WHERE device_id='phone'");
  await call(messages, alertMessage);
  sql.exec("UPDATE devices SET revoked_at_ms=NULL; UPDATE sessions SET created_at_ms=1 WHERE device_id='phone'");
  await call(messages, alertMessage);
  sql.exec(`UPDATE sessions SET created_at_ms=${Date.now()}; DELETE FROM room_members WHERE user_id='bob'`);
  await call(messages, { ...msg, push: { mention_user_ids: ["bob"] } });
  assert.equal(requests.length, 5);
});

for (const kind of ["channel", "group", "dm"]) {
  test(`muted ${kind} checks per-user mention exceptions, including scoped Bot sends`, async t => {
    const { call, env, keys, requests } = await pushGroup(t, kind);
    Object.assign(env, keys);
    assert.equal((await call(register, {
      ...subscription, muted_room_ids: ["room"],
    }, "tok_phone", "PUT")).status, 200);
    assert.equal((await call(messages, alertMessage)).status, 200);
    assert.equal((await call(messages, { ...msg, push: { mention_user_ids: ["alice"] } })).status, 200);
    assert.equal(requests.length, 0);
    const mentioned = { ...msg, push: { mention_user_ids: ["bob", "bob"] } };
    assert.equal((await call(messages, mentioned)).status, 200);
    assert.equal((await call(messages, {
      ...mentioned, sender_endpoint_id: "agt_valid:bdev",
    }, "btok_live")).status, 200);
    assert.equal(requests.length, kind === "dm" ? 0 : 2);
  });
}

test("APNs failures stay isolated and only terminal errors retire the exact registration", async t => {
  const { call, env, sql, keys, requests, apple } = await pushGroup(t);
  Object.assign(env, keys);
  const warnings = [];
  t.mock.method(console, "warn", (...args) => warnings.push(args.join(" ")));
  const put = () => call(register, subscription, "tok_phone", "PUT");
  const count = () => sql.prepare("SELECT count(*) AS n FROM push_tokens").get().n;
  assert.equal((await put()).status, 200);
  for (const reply of [
    url => { throw new Error("failed " + url); },
    () => Response.json({ reason: "InvalidProviderToken" }, { status: 403 }),
    () => Response.json({ reason: "BadTopic" }, { status: 400 }),
    () => Response.json({ reason: "TooManyRequests" }, { status: 429 }),
    () => Response.json({ reason: "InternalServerError" }, { status: 500 }),
    () => Response.json({ reason: "Unregistered", timestamp: 1 }, { status: 410 }),
    async () => {
      await put(); // Re-register while Apple is processing a prior notification.
      return Response.json({ reason: "Unregistered", timestamp: Date.now() }, { status: 410 });
    },
  ]) {
    apple.reply = reply;
    assert.equal((await call(messages, alertMessage)).status, 200);
    assert.equal(count(), 1);
  }
  assert.equal(requests.length, 7);
  assert.ok(!warnings.join(" ").includes(subscription.token.toLowerCase()));
  apple.reply = () => Response.json({ reason: "Unregistered", timestamp: Date.now() }, { status: 410 });
  assert.equal((await call(messages, alertMessage)).status, 200);
  assert.equal(count(), 0);
  assert.equal((await put()).status, 200);
  apple.reply = () => Response.json({ reason: "BadDeviceToken" }, { status: 400 });
  assert.equal((await call(messages, alertMessage)).status, 200);
  assert.equal(count(), 0);
});
