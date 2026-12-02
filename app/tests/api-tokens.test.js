require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { withDb } = require("./helpers/db");
const tokens = require("../src/services/api-tokens");

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");

async function user(m, email = "a@example.com") {
  return m.User.create({ email, passwordHash: "x" });
}

test("create returns the token once and stores only its hash and prefix", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const r = await tokens.createToken(a, { name: "Claude Desktop", expiresInDays: 90 });
  assert.equal(r.result, "created");
  assert.match(r.token, /^tw_[A-Za-z0-9_-]{43}$/);
  const row = await m.ApiToken.findById(r.id).lean();
  assert.equal(row.tokenHash, sha(r.token));
  assert.equal(row.prefix, r.token.slice(0, 10));
  assert.equal(row.scope, "read");
  assert.equal(row.sessionVersion, a.sessionVersion);
  assert.ok(!JSON.stringify(row).includes(r.token), "plain token not stored");
  const days = (row.expiresAt.getTime() - Date.now()) / 86400000;
  assert.ok(days > 89.9 && days <= 90, `expires in ${days} days`);
});

test("no expiry is allowed and stored as null", async (t) => {
  const m = await withDb(t);
  const r = await tokens.createToken(await user(m), { name: "ci", expiresInDays: 0 });
  assert.equal((await m.ApiToken.findById(r.id)).expiresAt, null);
});

test("verify accepts a good token and returns its owner and scope", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const { token } = await tokens.createToken(a, { name: "x", expiresInDays: 30 });
  const v = await tokens.verifyToken(token);
  assert.equal(v.result, "ok");
  assert.equal(String(v.user._id), String(a._id));
  assert.deepEqual(v.scopes, ["read"]);
});

test("verify rejects unknown, malformed, expired, void and orphaned tokens", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  assert.equal((await tokens.verifyToken("tw_nope")).result, "invalid");
  assert.equal((await tokens.verifyToken("")).result, "invalid");
  assert.equal((await tokens.verifyToken(undefined)).result, "invalid");

  const expired = await tokens.createToken(a, { name: "old", expiresInDays: 30 });
  await m.ApiToken.updateOne({ _id: expired.id }, { expiresAt: new Date(Date.now() - 1000) });
  assert.equal((await tokens.verifyToken(expired.token)).result, "invalid");

  const voided = await tokens.createToken(a, { name: "void", expiresInDays: 30 });
  await m.User.updateOne({ _id: a._id }, { $inc: { sessionVersion: 1 } });
  assert.equal((await tokens.verifyToken(voided.token)).result, "invalid");

  const b = await user(m, "b@example.com");
  const orphan = await tokens.createToken(b, { name: "o", expiresInDays: 30 });
  await m.User.deleteOne({ _id: b._id });
  assert.equal((await tokens.verifyToken(orphan.token)).result, "invalid");
});

test("a token with a scope other than read is reported as insufficient", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const { token, id } = await tokens.createToken(a, { name: "x", expiresInDays: 30 });
  // A future scope written straight to the collection; validators would refuse it.
  await m.ApiToken.collection.updateOne({ _id: id }, { $set: { scope: "write" } });
  assert.equal((await tokens.verifyToken(token)).result, "insufficient_scope");
});

test("lastUsedAt is written on use, at most once a minute", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const { token, id } = await tokens.createToken(a, { name: "x", expiresInDays: 30 });
  assert.equal((await m.ApiToken.findById(id)).lastUsedAt, undefined);
  await tokens.verifyToken(token);
  const first = (await m.ApiToken.findById(id)).lastUsedAt;
  assert.ok(first);
  await tokens.verifyToken(token);
  assert.equal((await m.ApiToken.findById(id)).lastUsedAt.getTime(), first.getTime());
});

test("names are checked and each user holds at most 10 tokens", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  assert.equal((await tokens.createToken(a, { name: "  ", expiresInDays: 30 })).result, "bad_name");
  assert.equal(
    (await tokens.createToken(a, { name: "x".repeat(61), expiresInDays: 30 })).result,
    "bad_name"
  );
  assert.equal((await tokens.createToken(a, { name: "x", expiresInDays: 7 })).result, "bad_expiry");
  for (let i = 0; i < 10; i++) await tokens.createToken(a, { name: `t${i}`, expiresInDays: 30 });
  assert.equal((await tokens.createToken(a, { name: "t10", expiresInDays: 30 })).result, "limit");
  const b = await user(m, "b@example.com");
  assert.equal((await tokens.createToken(b, { name: "b", expiresInDays: 30 })).result, "created");
});

test("list shows the owner's tokens with a status, never the hash", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const b = await user(m, "b@example.com");
  await tokens.createToken(a, { name: "live", expiresInDays: 30 });
  const old = await tokens.createToken(a, { name: "old", expiresInDays: 30 });
  await m.ApiToken.updateOne({ _id: old.id }, { expiresAt: new Date(Date.now() - 1000) });
  await tokens.createToken(b, { name: "b's", expiresInDays: 30 });
  const list = await tokens.listTokens(a);
  assert.deepEqual(list.map((x) => [x.name, x.status]).sort(), [
    ["live", "active"],
    ["old", "expired"],
  ]);
  assert.ok(list.every((x) => !("tokenHash" in x)));
  await m.User.updateOne({ _id: a._id }, { $inc: { sessionVersion: 1 } });
  const fresh = await m.User.findById(a._id);
  assert.equal((await tokens.listTokens(fresh)).find((x) => x.name === "live").status, "void");
});

test("revoke deletes only the owner's token", async (t) => {
  const m = await withDb(t);
  const a = await user(m);
  const b = await user(m, "b@example.com");
  const ta = await tokens.createToken(a, { name: "a", expiresInDays: 30 });
  assert.equal(await tokens.revokeToken(b, String(ta.id)), false);
  assert.equal(await tokens.revokeToken(b, "not-an-id"), false);
  assert.ok(await m.ApiToken.findById(ta.id));
  assert.equal(await tokens.revokeToken(a, String(ta.id)), true);
  assert.equal(await m.ApiToken.findById(ta.id), null);
  assert.equal((await tokens.verifyToken(ta.token)).result, "invalid");
});
