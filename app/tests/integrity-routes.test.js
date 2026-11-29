require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };
const html = { headers: { accept: "text/html" } };

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "r@example.com", password: PW });
  await models.User.updateOne({ email: "r@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "r@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  return { ...models, ...app, user, domain };
}

test("add, refuse and remove retired domains", async (t) => {
  const { post, Domain, domain } = await setup(t);
  const added = await post(`/domains/${domain._id}/retired`, { name: " Old-Brand.COM. " }, json);
  assert.equal(added.status, 200);
  assert.deepEqual(await added.json(), { ok: true, name: "old-brand.com" });
  const d = await Domain.findById(domain._id);
  assert.equal(d.retiredDomains.length, 1);
  assert.equal(d.retiredDomains[0].name, "old-brand.com");
  assert.equal(d.retiredDomains[0].state, "unknown");

  assert.equal(
    (await post(`/domains/${domain._id}/retired`, { name: "old-brand.com" }, json)).status,
    409
  );
  assert.equal(
    (await post(`/domains/${domain._id}/retired`, { name: "acme-corp.com" }, json)).status,
    400
  );
  assert.equal(
    (await post(`/domains/${domain._id}/retired`, { name: "not a domain" }, json)).status,
    400
  );

  const form = await post(`/domains/${domain._id}/retired`, { name: "older-brand.com" }, html);
  assert.equal(form.status, 302);
  assert.equal(form.headers.get("location"), `/domains/${domain._id}#retired`);
  const bad = await post(`/domains/${domain._id}/retired`, { name: "nope" }, html);
  assert.equal(
    bad.headers.get("location"),
    `/domains/${domain._id}?integrity=retired_invalid#retired`
  );

  const removed = await post(
    `/domains/${domain._id}/retired/delete`,
    { name: "old-brand.com" },
    json
  );
  assert.equal(removed.status, 200);
  assert.deepEqual(
    (await Domain.findById(domain._id)).retiredDomains.map((r) => r.name),
    ["older-brand.com"]
  );
});

test("at most 20 retired domains", async (t) => {
  const { post, Domain, domain } = await setup(t);
  await Domain.updateOne(
    { _id: domain._id },
    { retiredDomains: Array.from({ length: 20 }, (_, i) => ({ name: `old${i}.com` })) }
  );
  assert.equal(
    (await post(`/domains/${domain._id}/retired`, { name: "one-more.com" }, json)).status,
    422
  );
});

test("expiry window: 1 to 365 days", async (t) => {
  const { post, Domain, domain } = await setup(t);
  assert.equal(
    (await post(`/domains/${domain._id}/integrity`, { expiryDays: "45" }, json)).status,
    200
  );
  assert.equal((await Domain.findById(domain._id)).integrityExpiryDays, 45);
  assert.equal(
    (await post(`/domains/${domain._id}/integrity`, { expiryDays: "0" }, json)).status,
    400
  );
  assert.equal(
    (await post(`/domains/${domain._id}/integrity`, { expiryDays: "x" }, json)).status,
    400
  );
  assert.equal((await Domain.findById(domain._id)).integrityExpiryDays, 45);
});

test("another user's domain is 404", async (t) => {
  const { post, Domain, User } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  assert.equal(
    (await post(`/domains/${theirs._id}/retired`, { name: "a-b.com" }, json)).status,
    404
  );
  assert.equal(
    (await post(`/domains/${theirs._id}/integrity`, { expiryDays: "10" }, json)).status,
    404
  );
});

test("domain page shows the integrity panel, retired list and own-domain events", async (t) => {
  const { fetchWithCookies, Domain, Event, user, domain } = await setup(t);
  await Domain.updateOne(
    { _id: domain._id },
    {
      integrity: {
        checkedAt: new Date(),
        rdap: {
          registrar: "GoDaddy.com, LLC",
          expiresAt: new Date(Date.now() + 12 * 86400_000),
          statuses: ["client transfer prohibited"],
          dnssec: false,
          fetchedAt: new Date(),
        },
        ns: ["ns1.acme-dns.net", "ns2.acme-dns.net"],
        lame: [{ host: "ns2.acme-dns.net", reason: "EREFUSED" }],
        chain: [
          {
            base: "old-mailer.example",
            state: "free",
            hosts: [{ host: "spf.old-mailer.example", via: "spf" }],
          },
        ],
        caa: { at: "acme-corp.com", issue: ["letsencrypt.org"], issuewild: [] },
        findings: ["old-mailer.example (SPF) can be registered by anyone."],
      },
      retiredDomains: [
        {
          name: "old-brand.com",
          state: "registered",
          registrar: "Cheap Names",
          checkedAt: new Date(),
        },
      ],
    }
  );
  await Event.create({
    userId: user._id,
    domainId: domain._id,
    kind: "own_chain_registrable",
    severity: "critical",
    at: new Date(),
    payload: {
      subject: "old-mailer.example",
      detail: "in SPF via spf.old-mailer.example; anyone can register it",
    },
  });
  const html = await (
    await fetchWithCookies(`/domains/${domain._id}?integrity=retired_invalid`)
  ).text();
  assert.match(html, /id="integrity-h"/);
  assert.match(html, /GoDaddy\.com, LLC/);
  assert.match(html, /ns2\.acme-dns\.net[\s\S]*?lame/);
  assert.match(html, /letsencrypt\.org/);
  assert.match(html, /can be registered by anyone/);
  assert.match(html, /Registrable domain in your DNS/, "event label in the timeline");
  assert.match(
    html,
    /<span class="tw-mono">old-mailer\.example<\/span>/,
    "subject in the timeline"
  );
  assert.match(html, /old-brand\.com[\s\S]*?Cheap Names/);
  assert.match(html, /That is not a domain name/, "notice from the query string");

  const dash = await (await fetchWithCookies("/")).text();
  assert.match(dash, /Registrable domain in your DNS/);
});
