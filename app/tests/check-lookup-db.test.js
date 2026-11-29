// lookup() against the database: owned lists, confirmed sightings, scam numbers.
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { lookup } = require("../src/services/check/lookup");

async function seed(t) {
  const m = await withDb(t);
  const a = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const da = await m.Domain.create({ userId: a._id, name: "acme.com" });
  const db = await m.Domain.create({ userId: b._id, name: "other.com" });
  const s = (userId, domainId, lookalike, extra) =>
    m.Sighting.create({ userId, domainId, lookalike, ...extra });
  await s(a._id, da._id, "acme-login.com", { severity: "critical" });
  await s(a._id, da._id, "acme-pay.net", { severity: "high", inactive: true });
  await s(a._id, da._id, "acrne.com", { severity: "low" });
  await s(a._id, da._id, "acme-support.com", { severity: "critical", state: "dismissed" });
  await s(b._id, db._id, "evil-acme.com", { severity: "critical" });
  const page = {
    userId: a._id,
    ownedDomains: ["acme.com", "acme.ca", "acme-login.com"],
    ownedPhones: ["+1 514 555 0100"],
    impostorPhones: ["+1 800 555 0199"],
  };
  return { page };
}

test("owned domains, subdomains and email domains answer ours", async (t) => {
  const { page } = await seed(t);
  for (const input of ["https://www.acme.com/login", "acme.ca", "billing@acme.com"])
    assert.equal((await lookup(page, input)).verdict, "ours", input);
});

test("owned wins over a sighting of the same name", async (t) => {
  const { page } = await seed(t);
  assert.equal((await lookup(page, "acme-login.com")).verdict, "ours");
});

test("open high or critical sightings answer impostor, subdomains included", async (t) => {
  const { page } = await seed(t);
  const r = await lookup({ ...page, ownedDomains: ["acme.com"] }, "https://sso.acme-login.com/x");
  assert.deepEqual(r, { kind: "url", subject: "sso.acme-login.com", verdict: "impostor" });
  assert.equal((await lookup(page, "pay@acme-pay.net")).verdict, "impostor");
});

test("low, dismissed and other customers' sightings answer unknown", async (t) => {
  const { page } = await seed(t);
  for (const input of ["acrne.com", "acme-support.com", "evil-acme.com", "random.org"])
    assert.equal((await lookup(page, input)).verdict, "unknown", input);
});

test("phone numbers match the owned and scam lists", async (t) => {
  const { page } = await seed(t);
  assert.equal((await lookup(page, "514-555-0100")).verdict, "ours");
  assert.equal((await lookup(page, "1 (800) 555-0199")).verdict, "impostor");
  assert.equal((await lookup(page, "+1 514 555 0199")).verdict, "unknown");
});

test("bad input comes back as an error, not a verdict", async (t) => {
  const { page } = await seed(t);
  assert.deepEqual(await lookup(page, "not a thing"), { error: "invalid" });
  assert.deepEqual(await lookup(page, "http://10.0.0.1/"), { error: "ip" });
});
