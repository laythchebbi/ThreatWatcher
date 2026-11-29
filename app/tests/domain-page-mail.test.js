require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { campaignsFor } = require("../src/services/campaigns");

const PW = "correct horse battery";
const TENANT = "aaaaaaaa-1111-2222-3333-444444444444";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "mail@example.com", password: PW });
  await models.User.updateOne({ email: "mail@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "mail@example.com" });
  const mk = (name) =>
    models.Domain.create({
      userId: user._id,
      name,
      nextWatchAt: new Date(Date.now() + 3600_000),
      baselineDoneAt: new Date(),
    });
  const domain = await mk("acme-corp.com");
  const other = await mk("acme.net");
  const sighting = (domainId, lookalike, mail, over = {}) =>
    models.Sighting.create({
      userId: user._id,
      domainId,
      lookalike,
      severity: "high",
      similarity: 0.8,
      dns: { resolves: true, a: ["1.1.1.1"], mx: [], ns: [] },
      mail,
      ...over,
    });
  return { ...models, ...app, user, domain, other, sighting };
}

const readyMail = (over = {}) => ({
  checkedAt: new Date(),
  ready: true,
  providers: ["microsoft", "google"],
  spf: { present: true, nullPolicy: false, providers: ["microsoft"], includes: [] },
  dmarc: { present: true, policy: "none" },
  dkim: { selectors: ["selector1"], providers: ["microsoft"] },
  verifications: ["microsoft"],
  m365: { tenantId: TENANT, region: "NA" },
  ...over,
});

test("the domain page shows mail signals and the campaign across domains", async (t) => {
  const { fetchWithCookies, domain, other, sighting } = await setup(t);
  await sighting(domain._id, "acme-c0rp.com", readyMail());
  await sighting(other._id, "acme-net-billing.com", readyMail(), { severity: "critical" });
  const html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.match(html, /mail-ready/);
  assert.match(html, /ready to send/);
  assert.match(html, /Microsoft 365, Google/);
  assert.match(html, /DMARC<\/span> p=none/);
  assert.match(html, /DKIM<\/span> selector1/);
  assert.match(html, /shared with 1 other\b/);
  assert.match(html, /Mail campaigns/);
  assert.match(html, new RegExp(`data-campaign="${TENANT}"`));
  assert.match(html, /acme-c0rp\.com, acme-net-billing\.com/);
});

test("no campaign panel when every tenant has one lookalike, and no mail lines without a check", async (t) => {
  const { fetchWithCookies, domain, sighting } = await setup(t);
  await sighting(domain._id, "acme-c0rp.com", readyMail());
  await sighting(domain._id, "acme-corp.org", undefined);
  const html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.doesNotMatch(html, /Mail campaigns/);
  assert.doesNotMatch(html, /shared with/);
  assert.equal((html.match(/ready to send/g) || []).length, 1);
});

test("campaignsFor groups by tenant, skips own-tenant and other accounts", async (t) => {
  const { User, user, domain, other, sighting, Sighting } = await setup(t);
  await sighting(domain._id, "acme-c0rp.com", readyMail(), { severity: "medium" });
  await sighting(other._id, "acme-net-billing.com", readyMail(), { severity: "critical" });
  await sighting(domain._id, "acme-corp.co", readyMail({ ownTenant: true }));
  const stranger = await User.create({ email: "x@example.com", passwordHash: "x" });
  await Sighting.create({
    userId: stranger._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.net",
    mail: readyMail(),
  });
  const groups = await campaignsFor(user._id);
  assert.deepEqual(groups, [
    {
      tenantId: TENANT,
      lookalikes: ["acme-c0rp.com", "acme-net-billing.com"],
      size: 2,
      severity: "critical",
    },
  ]);
});

test("the timeline names the mail_ready event", async (t) => {
  const { fetchWithCookies, Event, user, domain, sighting } = await setup(t);
  const s = await sighting(domain._id, "acme-c0rp.com", readyMail());
  await Event.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: s._id,
    kind: "mail_ready",
    severity: "high",
    at: new Date(),
    payload: { lookalike: "acme-c0rp.com", mail: { providers: ["microsoft"], tenantId: TENANT } },
  });
  const html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.match(html, /Ready to send mail/);
});
