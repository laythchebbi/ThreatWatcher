require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
const IBAN = "FR1420041010050500013M02606";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "u@example.com", password: PW });
  await models.User.updateOne({ email: "u@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "u@example.com" });
  const other = await models.User.create({ email: "x@example.com", passwordHash: "x" });
  const mkDomain = (owner, name) =>
    models.Domain.create({
      userId: owner._id,
      name,
      nextWatchAt: new Date(Date.now() + 3600_000),
      baselineDoneAt: new Date(),
    });
  const acme = await mkDomain(user, "acme-corp.com");
  const north = await mkDomain(user, "northwind-bank.com");
  const theirs = await mkDomain(other, "acme-corp.com");
  const mk = (owner, domain, lookalike, contacts) =>
    models.Sighting.create({
      userId: owner._id,
      domainId: domain._id,
      lookalike,
      severity: "high",
      dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] },
      http: { status: 200, title: "Support", contacts },
    });
  const a = await mk(user, acme, "acme-corp-help.com", [
    { kind: "iban", value: IBAN },
    { kind: "phone", value: "+18005550199" },
    { kind: "telegram", value: "@acmehelpdesk" },
  ]);
  const b = await mk(user, north, "northwind-bank-help.com", [
    { kind: "whatsapp", value: "+18005550199" },
  ]);
  const c = await mk(user, acme, "acme-c0rp.com", [{ kind: "iban", value: IBAN }]);
  const z = await mk(other, theirs, "acme-corp-refund.com", [
    { kind: "telegram", value: "@acmehelpdesk" },
  ]);
  await models.Mention.create({
    userId: user._id,
    domainId: acme._id,
    source: "darkweb",
    sourceRef: "r1",
    excerpt: "acme-corp refund desk, call +1 800 555 0199",
    excerptHash: "h",
  });
  return { ...models, ...app, acme, north, a, b, c, z };
}

test("domain page shows contacts, masks IBANs and links shared values", async (t) => {
  const { fetchWithCookies, acme, north, a, b, c, z } = await setup(t);
  const res = await fetchWithCookies(`/domains/${acme._id}`);
  assert.equal(res.status, 200);
  const html = await res.text();

  assert.ok(!html.includes(IBAN), "full IBAN is not in the page");
  assert.ok(!html.includes("FR14"), "IBAN country and check digits are not in the page");
  assert.match(html, /•••• 2606/);
  assert.match(html, /ending 2606/, "screen readers hear the masked IBAN");

  assert.match(html, /id="s-[0-9a-f]{24}"/, "rows can be linked to");
  assert.match(html, /Shared contacts/);
  assert.ok(html.includes(`href="#s-${a._id}"`));
  assert.ok(html.includes(`href="#s-${c._id}"`));
  assert.ok(html.includes(`href="/domains/${north._id}#s-${b._id}"`), "cross-domain link");
  assert.match(html, /for northwind-bank\.com/);
  assert.match(html, /on 2 lookalikes/);
  assert.match(html, /@acmehelpdesk/);
  assert.ok(!html.includes(String(z._id)), "another user's lookalike is never linked");
  assert.ok(!html.includes("acme-corp-refund.com"));

  // Leak mention: the number in the excerpt links to both lookalikes.
  const mention = html.slice(html.indexOf('aria-labelledby="mentions-h"'));
  assert.match(mention, /Contacts in this mention/);
  assert.match(mention, /also on/);
  assert.ok(mention.includes(`/domains/${north._id}#s-${b._id}`));
});

test("a domain with no contacts shows the empty shared panel", async (t) => {
  const { fetchWithCookies, Domain, User } = await setup(t);
  const user = await User.findOne({ email: "u@example.com" });
  const empty = await Domain.create({ userId: user._id, name: "empty.example" });
  const html = await (await fetchWithCookies(`/domains/${empty._id}`)).text();
  assert.match(html, /No phone number, IBAN or chat account appears on more than one lookalike/);
});
