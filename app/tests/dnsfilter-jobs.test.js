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
const secrets = require("../src/services/dnsfilter/secrets");
const umbrella = require("../src/services/dnsfilter/providers/umbrella");
const dnsConfig = require("../src/services/dnsfilter/config");

const T0 = new Date("2026-11-29T10:00:00Z");
const at = (hours) => new Date(T0.getTime() + hours * 3600 * 1000);

beforeEach(() => {
  mailer._reset();
  umbrella._resetTokens();
  delete process.env.DNSFILTER_MAX_ACTIVE;
  dnsConfig._reset();
});

async function setup(t) {
  const models = await withDb(t);
  await Promise.all([DnsFilterEntry, DnsFilterConfig, DnsFilterAudit].map((m) => m.syncIndexes()));
  const user = await models.User.create({
    email: "o@example.com",
    passwordHash: "x",
    emailVerifiedAt: T0,
  });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  const sight = (lookalike, state = "open") =>
    models.Sighting.create({ userId: user._id, domainId: domain._id, lookalike, state });
  return { ...models, user, domain, sight };
}

/**
 * In-memory vendor: Cloudflare list items, keyed by value. Records every call so tests can
 * prove what was sent.
 */
function fakeCloudflare(initial = []) {
  const items = new Set(initial);
  const calls = [];
  let failWith = null;
  const fetch = async (url, init = {}) => {
    calls.push({ url: String(url), method: init.method || "GET", body: init.body });
    if (failWith) return new Response(JSON.stringify({ success: false, errors: [] }), failWith);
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
  return {
    fetch,
    items,
    calls,
    fail: (status, headers = {}) => {
      failWith = { status, headers };
    },
    heal: () => {
      failWith = null;
    },
  };
}

async function connectCloudflare(user) {
  const r = await service.connect(user, "cloudflare", {
    accountId: "0123456789abcdef0123456789abcdef",
    listId: "3f6f3c1e-4a51-4c3f-9a5e-1d2c3b4a5f60",
    token: "cf-secret-token",
  });
  assert.equal(r.ok, true, JSON.stringify(r));
}

test("confirm needs the box, an open sighting of the caller's and a host that passes the guards", async (t) => {
  const { user, sight, Domain, Sighting } = await setup(t);
  const s = await sight("acme-login.com");
  assert.equal(
    (await service.confirm(user, { sightingId: s._id, days: 30, confirmed: false }, T0)).reason,
    "not_confirmed"
  );
  const dismissed = await sight("acme-old.com", "dismissed");
  assert.equal(
    (await service.confirm(user, { sightingId: dismissed._id, days: 30, confirmed: true }, T0))
      .reason,
    "sighting_closed"
  );
  const other = await Sighting.create({
    userId: new Domain()._id,
    domainId: new Domain()._id,
    lookalike: "acme-x.com",
  });
  assert.equal(
    (await service.confirm(user, { sightingId: other._id, days: 30, confirmed: true }, T0)).reason,
    "not_found"
  );
  // a lookalike that covers the customer's own domain (would block mail.acme.com)
  const own = await sight("mail.acme.com");
  assert.equal(
    (await service.confirm(user, { sightingId: own._id, days: 30, confirmed: true }, T0)).reason,
    "own_domain"
  );
  assert.equal(
    (await service.confirm(user, { sightingId: s._id, days: 120, confirmed: true }, T0)).reason,
    "bad_days"
  );
  assert.equal(await DnsFilterEntry.countDocuments(), 0);
});

test("partner domains are refused, and the partner list itself is audited", async (t) => {
  const { user, sight } = await setup(t);
  const r = await service.setPartners(user, "northwind.example\n  bad value \nFabrikam.EXAMPLE");
  assert.deepEqual(r.partners, ["northwind.example", "fabrikam.example"]);
  assert.deepEqual(r.rejected, ["bad value"]);
  const s = await sight("pay.northwind.example");
  assert.equal(
    (await service.confirm(user, { sightingId: s._id, days: 30, confirmed: true }, T0)).reason,
    "partner_domain"
  );
  assert.equal(await DnsFilterAudit.countDocuments({ action: "partners" }), 1);
});

test("a confirmed block waits out the warning, mails the owner, and stays out of every filter meanwhile", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  const s = await sight("acme-login.com");
  const r = await service.confirm(user, { sightingId: s._id, days: 30, confirmed: true }, T0);
  assert.equal(r.ok, true);
  assert.equal(r.entry.state, "pending");
  assert.equal(r.entry.activatesAt.toISOString(), at(24).toISOString());
  assert.equal(r.entry.expiresAt.toISOString(), at(24 + 30 * 24).toISOString());
  assert.equal(mailer.outbox.length, 1);
  assert.match(mailer.outbox[0].subject, /acme-login\.com/);
  assert.match(mailer.outbox[0].text, /2026-11-30 10:00 UTC/);
  assert.match(mailer.outbox[0].text, /Cloudflare Gateway/);

  await jobs.tick({ now: at(23), fetch: cf.fetch });
  assert.equal(cf.calls.length, 0, "nothing reaches a vendor while pending");
  const feed = await service.feedFor(await DnsFilterConfig.findOne({ userId: user._id }), at(23));
  assert.equal(feed.entries.length, 0);

  // a second live block for the same host is refused
  assert.equal(
    (await service.confirm(user, { sightingId: s._id, days: 30, confirmed: true }, T0)).reason,
    "already_blocked"
  );
});

test("activation pushes to Cloudflare once, lists the host in the feeds, and audits each step", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  const s = await sight("acme-login.com");
  await service.setDefaults(user, { warnHours: 0, days: 7 });
  const { entry } = await service.confirm(user, { sightingId: s._id, confirmed: true }, T0);
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  const e = await DnsFilterEntry.findById(entry._id);
  assert.equal(e.state, "active");
  assert.equal(e.targets.length, 1);
  assert.equal(e.targets[0].kind, "cloudflare");
  assert.equal(e.targets[0].state, "pushed");
  assert.deepEqual([...cf.items], ["acme-login.com"]);
  const patch = cf.calls.find((c) => c.method === "PATCH");
  assert.match(JSON.parse(String(patch.body)).append[0].description, /until 2026-12-06/);

  // a second tick does nothing more
  const before = cf.calls.length;
  await jobs.tick({ now: at(0.2), fetch: cf.fetch });
  assert.equal(cf.calls.length, before);

  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  const feed = await service.feedFor(cfg, at(0.2));
  assert.deepEqual(
    feed.entries.map((x) => x.host),
    ["acme-login.com"]
  );
  assert.deepEqual(feed.protected, ["acme.com"]);
  const actions = (await DnsFilterAudit.find().sort({ _id: 1 })).map((a) => a.action);
  assert.deepEqual(actions, ["connect", "defaults", "confirm", "activate", "push"]);
});

test("a value already in the vendor list is marked preexisting and never removed by us", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare(["acme-login.com"]);
  await service.setDefaults(user, { warnHours: 0, days: 1 });
  const s = await sight("acme-login.com");
  const { entry } = await service.confirm(user, { sightingId: s._id, confirmed: true }, T0);
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  assert.equal((await DnsFilterEntry.findById(entry._id)).targets[0].state, "preexisting");
  await jobs.tick({ now: at(25), fetch: cf.fetch });
  const e = await DnsFilterEntry.findById(entry._id);
  assert.equal(e.state, "removed");
  assert.equal(e.endReason, "expired");
  assert.deepEqual([...cf.items], ["acme-login.com"], "the customer's own item is untouched");
  assert.equal(cf.calls.filter((c) => c.method === "PATCH").length, 0);
});

test("expiry removes the item from the vendor and frees the host", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  await service.setDefaults(user, { warnHours: 0, days: 1 });
  const s = await sight("acme-login.com");
  const { entry } = await service.confirm(user, { sightingId: s._id, confirmed: true }, T0);
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  await jobs.tick({ now: at(24.5), fetch: cf.fetch });
  const e = await DnsFilterEntry.findById(entry._id);
  assert.equal(e.state, "removed");
  assert.equal(e.liveKey, undefined);
  assert.equal(e.endedAt.toISOString(), e.expiresAt.toISOString());
  assert.equal(cf.items.size, 0);
  // the host can be confirmed again now
  const again = await service.confirm(user, { sightingId: s._id, confirmed: true }, at(25));
  assert.equal(again.ok, true);
});

test("a 429 pauses the vendor, keeps the target pending, and the next tick after the pause pushes", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  cf.fail(429, { "retry-after": "120" });
  await service.setDefaults(user, { warnHours: 0, days: 5 });
  const s = await sight("acme-login.com");
  const { entry } = await service.confirm(user, { sightingId: s._id, confirmed: true }, T0);
  await jobs.tick({ now: at(0), fetch: cf.fetch });
  let e = await DnsFilterEntry.findById(entry._id);
  assert.equal(e.targets[0].state, "pending");
  assert.equal(e.targets[0].attempts, 1);
  assert.match(e.targets[0].error, /429/);
  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  assert.equal(
    cfg.cloudflare.pausedUntil.toISOString(),
    new Date(at(0).getTime() + 120e3).toISOString()
  );
  assert.equal(await DnsFilterAudit.countDocuments({ action: "push_failed" }), 1);
  cf.heal();
  const calls = cf.calls.length;
  await jobs.tick({ now: new Date(at(0).getTime() + 60e3), fetch: cf.fetch });
  assert.equal(cf.calls.length, calls, "still paused");
  await jobs.tick({ now: new Date(at(0).getTime() + 10 * 60e3), fetch: cf.fetch });
  e = await DnsFilterEntry.findById(entry._id);
  assert.equal(e.targets[0].state, "pushed");
});

test("nightly cleanup removes a block whose sighting was dismissed, and one that now covers a partner", async (t) => {
  const { user, sight, Sighting } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  await service.setDefaults(user, { warnHours: 0, days: 30 });
  const a = await sight("acme-login.com");
  const b = await sight("pay-fabrikam.example");
  const ea = (await service.confirm(user, { sightingId: a._id, confirmed: true }, T0)).entry;
  const eb = (await service.confirm(user, { sightingId: b._id, confirmed: true }, T0)).entry;
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  assert.equal(cf.items.size, 2);
  await Sighting.updateOne({ _id: a._id }, { state: "dismissed" });
  await service.setPartners(user, "pay-fabrikam.example");
  await jobs.cleanup({ now: at(17), fetch: cf.fetch });
  for (const id of [ea._id, eb._id])
    assert.equal((await DnsFilterEntry.findById(id)).state, "removed");
  assert.equal((await DnsFilterEntry.findById(ea._id)).endReason, "sighting_closed");
  assert.equal((await DnsFilterEntry.findById(eb._id)).endReason, "partner_domain");
  assert.equal(cf.items.size, 0);
});

test("cancel during the warning sends nothing; removing an active block deletes it at the vendor", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  const s1 = await sight("acme-login.com");
  const s2 = await sight("acme-pay.com");
  const p = (await service.confirm(user, { sightingId: s1._id, days: 3, confirmed: true }, T0))
    .entry;
  assert.equal((await service.cancel(user, p._id, at(1))).ok, true);
  assert.equal((await DnsFilterEntry.findById(p._id)).state, "cancelled");
  await service.setDefaults(user, { warnHours: 0, days: 3 });
  const a = (await service.confirm(user, { sightingId: s2._id, confirmed: true }, at(1))).entry;
  await jobs.tick({ now: at(2), fetch: cf.fetch });
  assert.deepEqual([...cf.items], ["acme-pay.com"]);
  await service.cancel(user, a._id, at(3));
  await jobs.tick({ now: at(3), fetch: cf.fetch });
  assert.equal((await DnsFilterEntry.findById(a._id)).state, "removed");
  assert.equal(cf.items.size, 0);
  assert.ok(!cf.items.has("acme-login.com"));
});

test("renew moves the expiry within 1 to 90 days and is audited", async (t) => {
  const { user, sight } = await setup(t);
  await service.setDefaults(user, { warnHours: 0, days: 3 });
  const s = await sight("acme-login.com");
  const e = (await service.confirm(user, { sightingId: s._id, confirmed: true }, T0)).entry;
  await jobs.tick({ now: at(0.1) });
  assert.equal((await service.renew(user, e._id, 91, at(1))).reason, "bad_days");
  const r = await service.renew(user, e._id, 60, at(1));
  assert.equal(r.ok, true);
  assert.equal(
    (await DnsFilterEntry.findById(e._id)).expiresAt.toISOString(),
    at(1 + 60 * 24).toISOString()
  );
  assert.equal(await DnsFilterAudit.countDocuments({ action: "renew" }), 1);
});

test("disconnect first removes what we pushed, then forgets the credentials", async (t) => {
  const { user, sight } = await setup(t);
  await connectCloudflare(user);
  const cf = fakeCloudflare();
  await service.setDefaults(user, { warnHours: 0, days: 3 });
  const s = await sight("acme-login.com");
  const e = (await service.confirm(user, { sightingId: s._id, confirmed: true }, T0)).entry;
  await jobs.tick({ now: at(0.1), fetch: cf.fetch });
  const stored = await DnsFilterConfig.findOne({ userId: user._id });
  assert.notEqual(stored.cloudflare.token, "cf-secret-token", "token is sealed at rest");
  assert.equal(secrets.open(stored.cloudflare.token), "cf-secret-token");
  await service.disconnect(user, "cloudflare");
  assert.equal(
    (await DnsFilterConfig.findOne({ userId: user._id })).cloudflare.disconnecting,
    true
  );
  await jobs.tick({ now: at(0.2), fetch: cf.fetch });
  assert.equal(cf.items.size, 0);
  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  assert.equal(cfg.cloudflare.token, undefined);
  assert.equal(cfg.cloudflare.disconnecting, false);
  const entry = await DnsFilterEntry.findById(e._id);
  assert.equal(entry.state, "active", "still listed in the feeds");
  assert.equal(entry.targets[0].state, "removed");
  assert.equal(await DnsFilterAudit.countDocuments({ action: "disconnected" }), 1);
});

test("connect refuses malformed vendor ids and keeps nothing", async (t) => {
  const { user } = await setup(t);
  const r = await service.connect(user, "umbrella", {
    listId: "12/../3",
    apiKey: "k",
    apiSecret: "s",
  });
  assert.equal(r.ok, false);
  const n = await service.connect(user, "nextdns", { profile: "abc123", apiKey: "" });
  assert.equal(n.ok, false);
  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  assert.ok(!cfg || !cfg.umbrella.apiKey);
});

test("the live-entry cap is enforced per account", async (t) => {
  const { user, sight } = await setup(t);
  process.env.DNSFILTER_MAX_ACTIVE = "1";
  dnsConfig._reset();
  const a = await sight("acme-login.com");
  const b = await sight("acme-pay.com");
  assert.equal(
    (await service.confirm(user, { sightingId: a._id, days: 3, confirmed: true }, T0)).ok,
    true
  );
  assert.equal(
    (await service.confirm(user, { sightingId: b._id, days: 3, confirmed: true }, T0)).reason,
    "cap_reached"
  );
});

test("the feed token is shown once, stored hashed, and rotating it kills the old one", async (t) => {
  const { user } = await setup(t);
  const first = await service.rotateToken(user);
  const cfg = await DnsFilterConfig.findOne({ userId: user._id });
  assert.equal(cfg.feedTokenHash, secrets.hashToken(first));
  assert.ok(await service.byToken(first));
  const second = await service.rotateToken(user);
  assert.equal(await service.byToken(first), null);
  assert.ok(await service.byToken(second));
  assert.equal(await service.byToken("short"), null);
  assert.equal(await DnsFilterAudit.countDocuments({ action: "feed_token" }), 2);
});

test("the scheduler runs cleanup at start and again after 03:00 UTC", async (t) => {
  await setup(t);
  const runs = [];
  const clock = { t: new Date("2026-11-29T02:58:00Z") };
  const sched = jobs.createScheduler({
    deps: {},
    now: () => clock.t,
    intervalMs: 1_000_000,
    run: { tick: async () => runs.push("tick"), cleanup: async () => runs.push("cleanup") },
  });
  await sched.step();
  assert.deepEqual(runs, ["cleanup", "tick"]);
  clock.t = new Date("2026-11-29T02:59:00Z");
  await sched.step();
  assert.deepEqual(runs.slice(2), ["tick"]);
  clock.t = new Date("2026-11-29T03:01:00Z");
  await sched.step();
  assert.deepEqual(runs.slice(3), ["cleanup", "tick"]);
  clock.t = new Date("2026-11-29T04:00:00Z");
  await sched.step();
  assert.deepEqual(runs.slice(5), ["tick"]);
  await sched.stop();
});
