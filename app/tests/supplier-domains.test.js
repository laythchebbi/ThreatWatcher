require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { ensureTargets } = require("../src/services/targets");

const PW = "correct horse battery";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

/** One verified account with an own domain and a supplier domain, each with an open lookalike. */
async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const own = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const supplier = await models.Domain.create({
    userId: user._id,
    name: "northwind-paper.com",
    kind: "supplier",
    supplierName: "Northwind Paper",
    lastWatchedAt: new Date(Date.now() + 60_000),
    posture: { grade: "F", checkedAt: new Date(), findings: ["supplier finding"] },
  });
  await models.Sighting.create({
    userId: user._id,
    domainId: own._id,
    lookalike: "acme-c0rp.com",
    severity: "medium",
  });
  await models.Sighting.create({
    userId: user._id,
    domainId: supplier._id,
    lookalike: "northwind-paper-billing.com",
    severity: "critical",
  });
  await models.Event.create({
    userId: user._id,
    domainId: supplier._id,
    kind: "mx_live",
    severity: "critical",
    audience: "finance",
    payload: { lookalike: "northwind-paper-billing.com" },
  });
  return { ...models, ...app, user, own, supplier };
}

test("supplier domains never take a case number", async (t) => {
  const { Domain, user, own, supplier } = await setup(t);
  await ensureTargets(user._id);
  assert.equal((await Domain.findById(own._id)).target, 1);
  assert.equal((await Domain.findById(supplier._id)).target, undefined);
});

test("the domains list and its limit cover own domains only", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const html = await (await fetchWithCookies("/domains")).text();
  assert.match(html, /acme-corp\.com/);
  assert.doesNotMatch(html, /northwind-paper\.com/);
  assert.match(html, /1 of \d+ domains/);
});

test("supplier domains do not count against the own-domain limit", async (t) => {
  const { Domain, user, post } = await setup(t);
  // One own domain plus enough suppliers to reach the own-domain limit.
  const { env } = require("../src/config");
  for (let i = 1; i < env.MAX_DOMAINS_PER_ACCOUNT; i++)
    await Domain.create({ userId: user._id, name: `supplier${i}.com`, kind: "supplier" });
  const res = await post("/domains", { name: "acme-two.com" });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/domains");
  assert.ok(await Domain.findOne({ name: "acme-two.com", kind: "own" }));
});

test("the dashboard counts and lists own domains only", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const html = await (await fetchWithCookies("/")).text();
  assert.doesNotMatch(html, /northwind-paper/, "no supplier domain, sighting or event");
  assert.match(html, /acme-corp\.com/);
});

test("a supplier's domain page shows a supplier label, no case number and no posture", async (t) => {
  const { fetchWithCookies, supplier } = await setup(t);
  const res = await fetchWithCookies(`/domains/${supplier._id}`);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /SUPPLIER \/\/ TW-/);
  assert.match(html, /Northwind Paper/);
  assert.doesNotMatch(html, /TARGET \d/);
  assert.doesNotMatch(html, /Email posture/);
  assert.doesNotMatch(html, /supplier finding/);
  assert.doesNotMatch(html, /Have I Been Pwned/i);
  assert.match(html, /href="\/suppliers"/, "crumb or link back to suppliers");
  assert.match(html, /northwind-paper-billing\.com/, "lookalikes still listed");
});

test("an own domain page keeps its case number and posture", async (t) => {
  const { fetchWithCookies, own } = await setup(t);
  const html = await (await fetchWithCookies(`/domains/${own._id}`)).text();
  assert.match(html, /TARGET 01/);
  assert.match(html, /Email posture/);
});
