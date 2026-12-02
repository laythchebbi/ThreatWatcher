require("./helpers/env");
const { test, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const ReachCheck = require("../src/models/reachCheck");
const M365Connection = require("../src/models/m365Connection");
const { seal } = require("../src/lib/secret-box");
const runner = require("../src/services/reach/runner");
const { createStubReach } = require("../src/services/reach");

afterEach(() => runner.resetSourceFactory());

const TENANT = "11111111-1111-1111-1111-111111111111";
const CLIENT = "22222222-2222-2222-2222-222222222222";

async function setup(t, { connect = true } = {}) {
  const m = await withDb(t);
  await ReachCheck.syncIndexes();
  await M365Connection.syncIndexes();
  const user = await m.User.create({
    email: "r@example.com",
    passwordHash: "x",
    emailVerifiedAt: new Date(),
  });
  const domain = await m.Domain.create({ userId: user._id, name: "acme.com", target: 1 });
  const s1 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
  });
  const s2 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acrne.com",
  });
  if (connect)
    await M365Connection.create({
      userId: user._id,
      tenantId: TENANT,
      clientId: CLIENT,
      secretBox: seal("the-secret", runner.SECRET_PURPOSE),
      secretHint: "cret",
      clicks: true,
    });
  return { ...m, user, domain, s1, s2 };
}

const mailOf = (recipients, extra = {}) => ({
  windowDays: 90,
  messages: recipients,
  recipients,
  delivered: recipients,
  quarantined: 0,
  filtered: 0,
  failed: 0,
  outbound: 0,
  firstAt: recipients ? new Date("2026-10-01T00:00:00Z") : null,
  lastAt: recipients ? new Date("2026-10-02T00:00:00Z") : null,
  ...extra,
});
const clicksOf = (clicks) => ({
  windowDays: 30,
  clicks,
  users: clicks,
  allowed: clicks,
  blocked: 0,
  clickedThrough: 0,
  firstAt: clicks ? new Date("2026-11-01T00:00:00Z") : null,
  lastAt: clicks ? new Date("2026-11-01T00:00:00Z") : null,
});

test("queueing twice keeps one queued check", async (t) => {
  const { user, s1 } = await setup(t);
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  assert.equal(await ReachCheck.countDocuments({ sightingId: s1._id }), 1);
  assert.equal((await ReachCheck.findOne({ sightingId: s1._id })).status, "queued");
});

test("one sweep serves every queued check, stores counts and raises one event", async (t) => {
  const { user, s1, s2, Event } = await setup(t);
  const seen = [];
  runner.setSourceFactory((conn) => {
    seen.push(conn);
    return createStubReach({
      mail: { "acme-c0rp.com": mailOf(3) },
      clicks: { "acme-c0rp.com": clicksOf(1) },
    });
  });
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.requestCheck({ userId: user._id, sighting: s2 });
  await runner.drain(user._id);

  assert.equal(seen.length, 1, "one source for the whole batch");
  assert.deepEqual(
    {
      tenantId: seen[0].tenantId,
      clientId: seen[0].clientId,
      clientSecret: seen[0].clientSecret,
      clicks: seen[0].clicks,
    },
    { tenantId: TENANT, clientId: CLIENT, clientSecret: "the-secret", clicks: true }
  );
  const c1 = await ReachCheck.findOne({ sightingId: s1._id }).lean();
  assert.equal(c1.status, "done");
  assert.equal(c1.mail.recipients, 3);
  assert.equal(c1.clicks.available, true);
  assert.equal(c1.clicks.clicks, 1);
  const c2 = await ReachCheck.findOne({ sightingId: s2._id }).lean();
  assert.equal(c2.status, "done");
  assert.equal(c2.mail.recipients, 0);

  const events = await Event.find({ kind: "mail_reached" }).lean();
  assert.equal(events.length, 1, "only the lookalike that reached staff");
  assert.equal(String(events[0].sightingId), String(s1._id));
  assert.equal(events[0].severity, "critical", "a click makes it critical");
  assert.deepEqual(events[0].payload, {
    lookalike: "acme-c0rp.com",
    recipients: 3,
    messages: 3,
    outbound: 0,
    clicks: 1,
  });

  // Same numbers again: no second event. More recipients: a new one, high without clicks.
  runner.setSourceFactory(() =>
    createStubReach({
      mail: { "acme-c0rp.com": mailOf(3) },
      clicks: { "acme-c0rp.com": clicksOf(1) },
    })
  );
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  assert.equal(await Event.countDocuments({ kind: "mail_reached" }), 1);

  runner.setSourceFactory(() => createStubReach({ mail: { "acrne.com": mailOf(2) }, clicks: {} }));
  await runner.requestCheck({ userId: user._id, sighting: s2 });
  await runner.drain(user._id);
  const latest = await Event.findOne({ kind: "mail_reached", sightingId: s2._id }).lean();
  assert.equal(latest.severity, "high");
});

test("a reply from staff makes the event critical", async (t) => {
  const { user, s1, Event } = await setup(t);
  runner.setSourceFactory(() =>
    createStubReach({ mail: { "acme-c0rp.com": mailOf(1, { outbound: 1 }) } })
  );
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  assert.equal((await Event.findOne({ kind: "mail_reached" })).severity, "critical");
});

test("failures end as failed with a code and raise no event", async (t) => {
  const { user, s1, Event } = await setup(t, { connect: false });
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  assert.equal((await ReachCheck.findOne({ sightingId: s1._id })).error, "no_connection");

  await M365Connection.create({
    userId: user._id,
    tenantId: TENANT,
    clientId: CLIENT,
    secretBox: "v1.bad.box.x",
  });
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  assert.equal((await ReachCheck.findOne({ sightingId: s1._id })).error, "secret_unreadable");

  await M365Connection.updateOne(
    { userId: user._id },
    { secretBox: seal("s", runner.SECRET_PURPOSE) }
  );
  runner.setSourceFactory(() => ({
    check: async () => {
      const e = new Error("graph: forbidden");
      Object.assign(e, { code: "forbidden" });
      throw e;
    },
  }));
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  const c = await ReachCheck.findOne({ sightingId: s1._id });
  assert.equal(c.status, "failed");
  assert.equal(c.error, "forbidden");
  const conn = await M365Connection.findOne({ userId: user._id });
  assert.equal(conn.lastError, "forbidden");
  assert.equal(await Event.countDocuments({ kind: "mail_reached" }), 0);
});

test("clicks that fail keep the mail count", async (t) => {
  const { user, s1 } = await setup(t);
  runner.setSourceFactory(() =>
    createStubReach({ mail: { "acme-c0rp.com": mailOf(2) }, clicksError: "no_hunting_data" })
  );
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  await runner.drain(user._id);
  const c = await ReachCheck.findOne({ sightingId: s1._id }).lean();
  assert.equal(c.status, "done");
  assert.equal(c.mail.recipients, 2);
  assert.deepEqual(
    { available: c.clicks.available, error: c.clicks.error },
    { available: false, error: "no_hunting_data" }
  );
});

test("a check stuck running for 30 minutes can be queued again", async (t) => {
  const { user, s1 } = await setup(t);
  await ReachCheck.create({
    userId: user._id,
    domainId: s1.domainId,
    sightingId: s1._id,
    lookalike: s1.lookalike,
    status: "running",
    startedAt: new Date(Date.now() - 31 * 60_000),
  });
  assert.equal(runner.isStale(await ReachCheck.findOne({ sightingId: s1._id })), true);
  await runner.requestCheck({ userId: user._id, sighting: s1 });
  assert.equal((await ReachCheck.findOne({ sightingId: s1._id })).status, "queued");
});
