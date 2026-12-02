require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const mailer = require("../src/lib/mailer");
const DnsFilterEntry = require("../src/models/dnsFilterEntry");
const DnsFilterConfig = require("../src/models/dnsFilterConfig");
const DnsFilterAudit = require("../src/models/dnsFilterAudit");
const service = require("../src/services/dnsfilter/service");
const jobs = require("../src/services/dnsfilter/jobs");
const dnsConfig = require("../src/services/dnsfilter/config");
const { hashPassword } = require("../src/services/password");
const { deleteAccount } = require("../src/services/account");

const PW = "correct horse battery";
const T0 = new Date("2026-11-29T10:00:00Z");
const at = (hours) => new Date(T0.getTime() + hours * 3600 * 1000);

beforeEach(() => {
  mailer._reset();
  dnsConfig._reset();
});

async function setup(t) {
  const models = await withDb(t);
  await Promise.all([DnsFilterEntry, DnsFilterConfig, DnsFilterAudit].map((m) => m.syncIndexes()));
  const user = await models.User.create({
    email: "o@example.com",
    passwordHash: await hashPassword(PW),
    emailVerifiedAt: T0,
  });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  const sight = (lookalike) =>
    models.Sighting.create({ userId: user._id, domainId: domain._id, lookalike, state: "open" });
  return { ...models, user, sight };
}

/** In-memory Cloudflare list; `fail()` makes every call answer 403. */
function fakeCloudflare() {
  const items = new Set();
  let failing = false;
  const fetch = async (url, init = {}) => {
    if (failing)
      return new Response(JSON.stringify({ success: false, errors: [] }), { status: 403 });
    if ((init.method || "GET") === "GET") {
      return Response.json({
        success: true,
        result: [...items].map((value) => ({ value })),
        result_info: { total_pages: 1 },
      });
    }
    const body = JSON.parse(String(init.body));
    for (const a of body.append || []) items.add(a.value);
    for (const r of body.remove || []) items.delete(r);
    return Response.json({ success: true, result: {} });
  };
  return { fetch, items, fail: () => (failing = true) };
}

async function pushedEntry({ user, sight }, cf) {
  const r = await service.connect(user, "cloudflare", {
    accountId: "0123456789abcdef0123456789abcdef",
    listId: "3f6f3c1e-4a51-4c3f-9a5e-1d2c3b4a5f60",
    token: "cf-secret-token",
  });
  assert.equal(r.ok, true, JSON.stringify(r));
  await service.rotateToken(user);
  await service.setDefaults(user, { warnHours: 0, days: 7 });
  const s = await sight("acme-login.com");
  const { entry } = await service.confirm(user, { sightingId: s._id, confirmed: true }, T0);
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  assert.deepEqual([...cf.items], ["acme-login.com"]);
  return entry;
}

const del = (user) => deleteAccount(user, { typedEmail: user.email, password: PW });
const counts = async (userId) => ({
  configs: await DnsFilterConfig.countDocuments({ userId }),
  entries: await DnsFilterEntry.countDocuments({ userId }),
  audits: await DnsFilterAudit.countDocuments({ userId }),
});

test("deleting the account revokes the feed and removes pushed blocks before forgetting the vendor", async (t) => {
  const ctx = await setup(t);
  const cf = fakeCloudflare();
  const entry = await pushedEntry(ctx, cf);

  assert.equal(await del(ctx.user), "deleted");
  const cfg = await DnsFilterConfig.findOne({ userId: ctx.user._id });
  assert.ok(cfg.accountDeletedAt, "kept only until the vendor list is clean");
  assert.equal(cfg.feedTokenHash, undefined, "feed stops answering at once");
  assert.equal(cfg.cloudflare.disconnecting, true);
  assert.equal((await DnsFilterEntry.findById(entry._id)).state, "removing");

  await jobs.tick({ now: at(0.2), fetch: cf.fetch });
  assert.deepEqual([...cf.items], [], "the block left the customer's Cloudflare list");
  assert.deepEqual(await counts(ctx.user._id), { configs: 0, entries: 0, audits: 0 });
});

test("an account with nothing pushed loses its DNS-filter data at once", async (t) => {
  const ctx = await setup(t);
  await service.setPartners(ctx.user, "partner.example");
  const s = await ctx.sight("acme-help.com");
  await service.confirm(ctx.user, { sightingId: s._id, confirmed: true, days: 7 }, T0);

  assert.equal(await del(ctx.user), "deleted");
  assert.deepEqual(await counts(ctx.user._id), { configs: 0, entries: 0, audits: 0 });
});

test("a vendor that keeps refusing does not keep the credentials past 30 days", async (t) => {
  const ctx = await setup(t);
  const cf = fakeCloudflare();
  await pushedEntry(ctx, cf);
  cf.fail();

  assert.equal(await del(ctx.user), "deleted");
  await jobs.tick({ now: at(1), fetch: cf.fetch });
  assert.equal((await counts(ctx.user._id)).configs, 1, "still retrying");

  // deleteAccount stamps the real clock, so count the 30 days from the stored deletion time.
  const { accountDeletedAt } = await DnsFilterConfig.findOne({ userId: ctx.user._id });
  const later = new Date(accountDeletedAt.getTime() + 31 * 24 * 3600 * 1000);
  await jobs.tick({ now: later, fetch: cf.fetch });
  assert.deepEqual(await counts(ctx.user._id), { configs: 0, entries: 0, audits: 0 });
});
