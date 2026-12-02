require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const claims = require("../src/services/free-scan/claims");
const { LIMITS } = require("../src/services/free-scan/limits");

const txtResolver = (table) => ({
  resolveTxt: async (name) => {
    if (!table[name]) throw Object.assign(new Error("ENODATA"), { code: "ENODATA" });
    return table[name];
  },
});

test("a claim carries a random 32-hex token and the record to publish", async (t) => {
  await withDb(t);
  const now = new Date("2026-11-29T12:00:00Z");
  const c = await claims.createClaim("acme.com", { now: () => now });
  assert.match(c.token, /^[0-9a-f]{32}$/);
  assert.equal(claims.txtRecord(c.token), `threat-watcher-verify=${c.token}`);
  assert.equal(c.expiresAt.getTime(), now.getTime() + LIMITS.claimMs);
  const other = await claims.createClaim("acme.com", { now: () => now });
  assert.notEqual(other.token, c.token);
});

test("check passes only on an exact apex TXT match, then stays verified for 7 days", async (t) => {
  await withDb(t);
  let now = new Date("2026-11-29T12:00:00Z");
  const clock = () => now;
  const c = await claims.createClaim("acme.com", { now: clock });
  const id = String(c._id);
  const record = claims.txtRecord(c.token);

  assert.deepEqual(
    await claims.checkClaim(id, "acme.com", { resolver: txtResolver({}), now: clock }),
    { error: "not_in_dns" }
  );
  const near = txtResolver({ "acme.com": [[`${record}x`], ["v=spf1 -all"]] });
  assert.deepEqual(await claims.checkClaim(id, "acme.com", { resolver: near, now: clock }), {
    error: "not_in_dns",
  });
  const sub = txtResolver({ "www.acme.com": [[record]] });
  assert.deepEqual(await claims.checkClaim(id, "acme.com", { resolver: sub, now: clock }), {
    error: "not_in_dns",
  });
  assert.equal(await claims.isVerified(id, "acme.com", { now: clock }), false);

  // TXT strings longer than 255 chars arrive split; the parts join.
  const split = txtResolver({ "acme.com": [[record.slice(0, 10), record.slice(10)]] });
  assert.deepEqual(await claims.checkClaim(id, "acme.com", { resolver: split, now: clock }), {
    ok: true,
  });
  assert.equal(await claims.isVerified(id, "acme.com", { now: clock }), true);
  assert.equal(await claims.isVerified(id, "other.com", { now: clock }), false);

  now = new Date(now.getTime() + LIMITS.verifiedMs + 1);
  assert.equal(await claims.isVerified(id, "acme.com", { now: clock }), false);
});

test("expired, foreign and malformed claim ids do not verify", async (t) => {
  await withDb(t);
  let now = new Date("2026-11-29T12:00:00Z");
  const clock = () => now;
  const c = await claims.createClaim("acme.com", { now: clock });
  const resolver = txtResolver({ "acme.com": [[claims.txtRecord(c.token)]] });
  assert.deepEqual(await claims.checkClaim(String(c._id), "evil.com", { resolver, now: clock }), {
    error: "no_claim",
  });
  assert.deepEqual(await claims.checkClaim("not-an-id", "acme.com", { resolver, now: clock }), {
    error: "no_claim",
  });
  assert.equal(await claims.isVerified("not-an-id", "acme.com", { now: clock }), false);
  now = new Date(now.getTime() + LIMITS.claimMs + 1);
  assert.deepEqual(await claims.checkClaim(String(c._id), "acme.com", { resolver, now: clock }), {
    error: "no_claim",
  });
});
