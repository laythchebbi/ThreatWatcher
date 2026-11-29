require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");

const { syncFeed, PRUNE_AFTER_MS } = require("../src/services/intel/feed-sync");
const feeds = require("../src/services/intel/feeds");
const { TLP_AMBER, producerIdentity, indicatorId } = require("../src/services/intel/stix");
const { validate } = require("../src/services/intel/stix-validate");

const T0 = new Date("2026-11-29T12:00:00Z");
const later = (ms) => new Date(T0.getTime() + ms);

async function setup(models) {
  const { User, Domain, Sighting } = models;
  const u = await User.create({ email: "s@example.com", passwordHash: "x" });
  const d = await Domain.create({ userId: u._id, name: "acme-corp.com", target: 1 });
  const base = { userId: u._id, domainId: d._id, firstSeenAt: new Date("2026-11-20T00:00:00Z") };
  const high = await Sighting.create({ ...base, lookalike: "acme-c0rp.com", severity: "high" });
  const low = await Sighting.create({ ...base, lookalike: "acme-corp.net", severity: "low" });
  const dismissed = await Sighting.create({
    ...base,
    lookalike: "acmecorp.com",
    severity: "critical",
    state: "dismissed",
  });
  const defensive = await Sighting.create({
    ...base,
    lookalike: "acme-corp.org",
    severity: "high",
    rdap: { defensive: true },
  });
  const gone = await Sighting.create({
    ...base,
    lookalike: "acme-corp.co",
    severity: "high",
    inactive: true,
  });
  const feed = await feeds.getOrCreate(u._id);
  return { u, d, high, low, dismissed, defensive, gone, feed };
}

test("first sync stores the marking, the producer and eligible indicators only", async (t) => {
  const models = await withDb(t);
  const { u, high, feed } = await setup(models);
  const r = await syncFeed(feed, { now: T0 });
  const rows = await models.StixObject.find({ userId: u._id }).lean();
  const ids = rows.map((r) => r.stixId).sort();
  assert.deepEqual(ids, [TLP_AMBER.id, producerIdentity().id, indicatorId(u._id, high._id)].sort());
  assert.equal(r.written, 3);
  for (const row of rows) {
    assert.deepEqual(validate(row.object), [], row.stixId);
    assert.equal(row.dateAdded.getTime(), T0.getTime());
    assert.equal(row.version, row.object.modified || row.object.created);
  }
  const fresh = await models.IntelFeed.findById(feed._id);
  assert.equal(fresh.syncedAt.getTime(), T0.getTime());
});

test("minimum severity low includes the low lookalike", async (t) => {
  const models = await withDb(t);
  const { u, low, feed } = await setup(models);
  feed.minSeverity = "low";
  await syncFeed(feed, { now: T0 });
  assert.ok(await models.StixObject.exists({ userId: u._id, stixId: indicatorId(u._id, low._id) }));
});

test("a rerun with no change writes nothing, even if lastSeenAt moved", async (t) => {
  const models = await withDb(t);
  const { high, feed } = await setup(models);
  await syncFeed(feed, { now: T0 });
  await models.Sighting.updateOne({ _id: high._id }, { lastSeenAt: later(1000) });
  const r = await syncFeed(feed, { now: later(60_000) });
  assert.equal(r.written, 0);
});

test("a severity change writes a new version with a later modified and dateAdded", async (t) => {
  const models = await withDb(t);
  const { u, high, feed } = await setup(models);
  await syncFeed(feed, { now: T0 });
  await models.Sighting.updateOne({ _id: high._id }, { severity: "critical" });
  const r = await syncFeed(feed, { now: later(60_000) });
  assert.equal(r.written, 1);
  const row = await models.StixObject.findOne({ stixId: indicatorId(u._id, high._id) }).lean();
  assert.equal(row.object.confidence, 85);
  assert.equal(row.object.created, T0.toISOString());
  assert.equal(row.object.modified, later(60_000).toISOString());
  assert.equal(row.dateAdded.getTime(), later(60_000).getTime());
  assert.deepEqual(validate(row.object), []);
});

test("a dismissed lookalike expires, then a reopen restores it", async (t) => {
  const models = await withDb(t);
  const { u, high, feed } = await setup(models);
  await syncFeed(feed, { now: T0 });
  await models.Sighting.updateOne({ _id: high._id }, { state: "dismissed" });
  await syncFeed(feed, { now: later(60_000) });
  let row = await models.StixObject.findOne({ stixId: indicatorId(u._id, high._id) }).lean();
  assert.equal(row.expired, true);
  assert.equal(row.object.valid_until, later(60_000).toISOString());
  assert.equal(row.pruneAt.getTime(), later(60_000 + PRUNE_AFTER_MS).getTime());
  assert.deepEqual(validate(row.object), []);

  // Unchanged on the next run: still expired, no new version.
  assert.equal((await syncFeed(feed, { now: later(120_000) })).written, 0);

  await models.Sighting.updateOne({ _id: high._id }, { state: "open" });
  await syncFeed(feed, { now: later(180_000) });
  row = await models.StixObject.findOne({ stixId: indicatorId(u._id, high._id) }).lean();
  assert.equal(row.expired, false);
  assert.equal(row.object.valid_until, undefined);
  assert.equal(row.pruneAt, null);
  assert.equal(row.object.modified, later(180_000).toISOString());
});

test("a deleted sighting expires too, and expired rows are pruned after 30 days", async (t) => {
  const models = await withDb(t);
  const { u, high, feed } = await setup(models);
  await syncFeed(feed, { now: T0 });
  await models.Sighting.deleteOne({ _id: high._id });
  await syncFeed(feed, { now: later(1000) });
  assert.equal(
    (await models.StixObject.findOne({ stixId: indicatorId(u._id, high._id) })).expired,
    true
  );
  await syncFeed(feed, { now: later(1000 + PRUNE_AFTER_MS + 1) });
  assert.equal(await models.StixObject.exists({ stixId: indicatorId(u._id, high._id) }), null);
  // The marking and the producer stay.
  assert.equal(await models.StixObject.countDocuments({ userId: u._id }), 2);
});

test("modified always moves forward, even within the same millisecond", async (t) => {
  const models = await withDb(t);
  const { u, high, feed } = await setup(models);
  await syncFeed(feed, { now: T0 });
  await models.Sighting.updateOne({ _id: high._id }, { severity: "critical" });
  await syncFeed(feed, { now: T0 });
  const row = await models.StixObject.findOne({ stixId: indicatorId(u._id, high._id) }).lean();
  assert.ok(Date.parse(row.object.modified) > Date.parse(row.object.created));
});

test("another customer's lookalikes never enter the collection", async (t) => {
  const models = await withDb(t);
  const { u, feed } = await setup(models);
  const other = await models.User.create({ email: "o@example.com", passwordHash: "x" });
  const od = await models.Domain.create({ userId: other._id, name: "other.com" });
  await models.Sighting.create({
    userId: other._id,
    domainId: od._id,
    lookalike: "0ther.com",
    severity: "critical",
  });
  await syncFeed(feed, { now: T0 });
  const rows = await models.StixObject.find({}).lean();
  assert.ok(rows.every((r) => String(r.userId) === String(u._id)));
  assert.ok(!JSON.stringify(rows).includes("0ther.com"));
});

test("feeds: tokens are hashed, rotate, revoke, and tokenless feeds coexist", async (t) => {
  const models = await withDb(t);
  const a = await models.User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await models.User.create({ email: "b@example.com", passwordHash: "x" });
  const fa = await feeds.getOrCreate(a._id);
  const fb = await feeds.getOrCreate(b._id);
  assert.equal(String((await feeds.getOrCreate(a._id))._id), String(fa._id));
  assert.notEqual(fa.taxii.collectionId, fb.taxii.collectionId);
  const t1 = await feeds.issueToken(fa);
  assert.match(t1, /^twx_[A-Za-z0-9_-]{43}$/);
  const stored = await models.IntelFeed.findById(fa._id).lean();
  assert.equal(stored.taxii.tokenHash, feeds.hashToken(t1));
  assert.equal(stored.taxii.tokenHint, t1.slice(-4));
  assert.ok(!JSON.stringify(stored).includes(t1));
  assert.equal(String((await feeds.findByToken(t1))._id), String(fa._id));
  const t2 = await feeds.issueToken(fa);
  assert.equal(await feeds.findByToken(t1), null);
  assert.ok(await feeds.findByToken(t2));
  await feeds.revokeToken(fa);
  assert.equal(await feeds.findByToken(t2), null);
  assert.equal(await feeds.findByToken("nope"), null);
  await feeds.revokeToken(fb);
});
