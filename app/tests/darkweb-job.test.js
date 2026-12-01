require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const {
  INTERVAL_MS,
  READERS,
  claimSource,
  createSourceScheduler,
  ensureBuiltinSources,
  readSource,
} = require("../src/services/darkweb/job");
const { ENDPOINT } = require("../src/services/darkweb/readers/ransomlook");

const NOW = new Date("2026-11-30T12:00:00Z");
const MIN = 60_000;
const HOUR = 60 * MIN;
const WEB_URL = "https://leaks.example.net/board";

const item = (n, body = `post ${n} lists acme-corp.com staff logins`) => ({
  sourceKind: "web",
  pageUrl: `${WEB_URL}/${n}`,
  title: `Post ${n}`,
  body,
  ref: `${WEB_URL}/${n}`,
  link: `${WEB_URL}/${n}`,
});

/** A reader stub that returns the queued results in order, and records its calls. */
function stubReader(...results) {
  const calls = [];
  const fn = async (source) => {
    calls.push(source);
    const next = results.length > 1 ? results.shift() : results[0];
    return typeof next === "function" ? next(source) : next;
  };
  return Object.assign(fn, { calls });
}

async function setup(t, sourceFields = {}) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "j@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: NOW,
  });
  const source = await models.DarkwebSource.create({
    url: WEB_URL,
    kind: "web",
    nextReadAt: new Date(NOW.getTime() - MIN),
    ...sourceFields,
  });
  return { models, domain, source };
}

const deps = (models, web, extra = {}) => ({
  models,
  readers: { ...READERS, web },
  now: NOW,
  random: () => 0,
  ...extra,
});

test("intervals match the constraints", () => {
  assert.deepEqual(INTERVAL_MS, {
    ransomlook: 30 * MIN,
    telegram: 30 * MIN,
    web: 60 * MIN,
    onion: 60 * MIN,
  });
  assert.deepEqual(Object.keys(READERS).sort(), ["onion", "ransomlook", "telegram", "web"]);
});

test("a due source is claimed once even with two concurrent ticks", async (t) => {
  const { models } = await setup(t);
  const web = stubReader({ items: [], error: null });
  const scheduler = createSourceScheduler({
    deps: { models, readers: { ...READERS, web }, random: () => 0 },
    now: () => NOW,
  });
  const started = await Promise.all([scheduler.tick(), scheduler.tick()]);
  await scheduler.stop();
  assert.equal(started[0] + started[1], 1);
  assert.equal(web.calls.length, 1);
  const after = await models.DarkwebSource.findOne({ url: WEB_URL }).lean();
  assert.equal(after.readingSince, null);
  assert.equal(after.nextReadAt.getTime(), NOW.getTime() + INTERVAL_MS.web);
});

test("claimSource skips disabled, not-due and legacy kinds, and treats a missing nextReadAt as due", async (t) => {
  const { models, source } = await setup(t, { enabled: false });
  await models.DarkwebSource.create({
    url: "https://later.example.net/",
    kind: "web",
    nextReadAt: new Date(NOW.getTime() + MIN),
  });
  await models.DarkwebSource.create({
    url: "http://forumxxxxxxxxxxxx.onion/",
    kind: "forum",
    nextReadAt: new Date(NOW.getTime() - HOUR),
  });
  assert.equal(await claimSource(NOW), null);
  // A legacy row written before nextReadAt and readingSince existed.
  await models.DarkwebSource.collection.insertOne({
    url: "https://legacy.example.net/",
    kind: "web",
    enabled: true,
  });
  const claimed = await claimSource(NOW);
  assert.equal(claimed?.url, "https://legacy.example.net/");
  assert.equal(claimed.readingSince.getTime(), NOW.getTime());
  assert.equal(await claimSource(NOW), null);
  // A claim older than 20 minutes is abandoned and can be re-taken.
  await models.DarkwebSource.updateOne(
    { _id: source._id },
    { enabled: true, readingSince: new Date(NOW.getTime() - 21 * MIN) }
  );
  assert.equal(String((await claimSource(NOW))?._id), String(source._id));
});

test("a read stores items and creates mentions; an identical read creates no events", async (t) => {
  const { models, domain, source } = await setup(t);
  const web = stubReader({ items: [item(1), item(2, "nothing relevant here")], error: null });

  const first = await readSource(source, deps(models, web));
  assert.deepEqual(first, { stored: 2, changed: 2, error: null });
  const pages = await models.DarkwebPage.find({ sourceUrl: WEB_URL }).sort({ pageUrl: 1 }).lean();
  assert.equal(pages.length, 2);
  assert.equal(pages[0].sourceKind, "web");
  assert.equal(pages[0].ref, `${WEB_URL}/1`);
  assert.match(pages[0].textHash, /^[0-9a-f]{64}$/);
  assert.match(pages[0].bodyHash, /^[0-9a-f]{64}$/);
  assert.notEqual(pages[0].textHash, pages[0].bodyHash);
  const mention = await models.Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(mention.source, "web");
  assert.equal(mention.sourceRef, `${WEB_URL}/1`);
  const events = await models.Event.countDocuments({ domainId: domain._id });
  assert.equal(events, 1);

  const second = await readSource(source, deps(models, web));
  assert.deepEqual(second, { stored: 2, changed: 0, error: null });
  assert.equal(await models.Event.countDocuments({ domainId: domain._id }), events);
  assert.equal(await models.DarkwebPage.countDocuments({ sourceUrl: WEB_URL }), 2);

  const after = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(after.lastStatus, "ok");
  assert.equal(after.lastItems, 2);
  assert.equal(after.lastCrawledAt.getTime(), NOW.getTime());
  assert.equal(after.failures, 0);
  assert.equal(after.readingSince, null);
});

test("a changed item text counts as changed and is matched again", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader(
    { items: [item(1, "quiet")], error: null },
    { items: [item(1, "now it names acme-corp.com")], error: null }
  );
  await readSource(source, deps(models, web));
  assert.equal(await models.Mention.countDocuments(), 0);
  const second = await readSource(source, deps(models, web));
  assert.equal(second.changed, 1);
  assert.equal(await models.Mention.countDocuments(), 1);
});

test("a reader error backs off, a good read resets failures, rate_limited doubles too", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader(
    { items: [], error: "http_500", status: 500 },
    { items: [item(1)], error: null },
    { items: [], error: "rate_limited", status: 429 },
    { items: [], error: "rate_limited", status: 429 }
  );
  // Each read gets the freshly claimed row, as the scheduler does.
  const fresh = () => models.DarkwebSource.findById(source._id);

  const r1 = await readSource(await fresh(), deps(models, web));
  assert.equal(r1.error, "http_500");
  let s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.lastError, "http_500");
  assert.equal(s.lastErrorAt.getTime(), NOW.getTime());
  assert.equal(s.lastStatus, "error");
  assert.equal(s.failures, 1);
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + 2 * INTERVAL_MS.web);
  assert.equal(s.readingSince, null);

  await readSource(await fresh(), deps(models, web));
  s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.failures, 0);
  assert.equal(s.lastStatus, "ok");
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + INTERVAL_MS.web);

  await readSource(await fresh(), deps(models, web));
  s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.lastError, "rate_limited");
  assert.equal(s.failures, 1);
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + 2 * INTERVAL_MS.web);

  await readSource(await fresh(), deps(models, web));
  s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.failures, 2);
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + 4 * INTERVAL_MS.web);
});

test("back-off is capped at 6 hours and jitter adds up to 10%", async (t) => {
  const { models, source } = await setup(t, { failures: 6 });
  const web = stubReader({ items: [], error: "http_503", status: 503 });
  await readSource(source, deps(models, web, { random: () => 0.999 }));
  const s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.failures, 7);
  const delay = s.nextReadAt.getTime() - NOW.getTime();
  assert.ok(delay >= 6 * HOUR && delay < 6.6 * HOUR, `delay ${delay}`);
});

test("a network failure is unreachable; tor_not_configured does not count as a failure", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader(
    { items: [], error: "UND_ERR_CONNECT_TIMEOUT" },
    { items: [], error: "tor_not_configured" }
  );
  await readSource(source, deps(models, web));
  let s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.lastStatus, "unreachable");
  assert.equal(s.failures, 1);

  await models.DarkwebSource.updateOne({ _id: source._id }, { failures: 0 });
  await readSource(source, deps(models, web));
  s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.lastError, "tor_not_configured");
  assert.equal(s.lastStatus, "error");
  assert.equal(s.failures, 0);
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + INTERVAL_MS.web);
});

test("a reader that throws is recorded as an error and the claim is released", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader(() => {
    throw new Error("boom");
  });
  const r = await readSource(source, deps(models, web));
  assert.equal(r.error, "reader_failed");
  const s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.lastStatus, "error");
  assert.equal(s.failures, 1);
  assert.equal(s.readingSince, null);
});

test("a match failure releases the claim, backs off, and the next read matches the items", async (t) => {
  const { models, domain, source } = await setup(t);
  const web = stubReader({ items: [item(1)], error: null });
  const failing = async () => {
    throw new Error("matcher down");
  };
  const fresh = () => models.DarkwebSource.findById(source._id);

  const r1 = await readSource(await fresh(), deps(models, web, { matchItems: failing }));
  assert.equal(r1.error, "match_failed");
  let s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.readingSince, null);
  assert.equal(s.lastError, "match_failed");
  assert.equal(s.lastStatus, "error");
  assert.equal(s.failures, 1);
  assert.equal(s.nextReadAt.getTime(), NOW.getTime() + 2 * INTERVAL_MS.web);
  assert.equal(await models.Mention.countDocuments(), 0);
  // The page is stored but carries no hash: the match never finished.
  const page = await models.DarkwebPage.findOne({ sourceUrl: WEB_URL }).lean();
  assert.equal(page.body, item(1).body);
  assert.equal(page.textHash, undefined);

  const r2 = await readSource(await fresh(), deps(models, web));
  assert.deepEqual(r2, { stored: 1, changed: 1, error: null });
  const m = await models.Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m?.sourceRef, `${WEB_URL}/1`);
  s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.failures, 0);
});

test("a partial bulkWrite leaves the written items to be matched on the next read", async (t) => {
  const { models, domain, source } = await setup(t);
  const web = stubReader({ items: [item(1), item(2)], error: null });
  // Writes the first upsert for real, then fails, as an interrupted unordered bulkWrite can.
  const flakyPage = Object.create(models.DarkwebPage);
  flakyPage.bulkWrite = async (ops) => {
    await models.DarkwebPage.bulkWrite(ops.slice(0, 1));
    throw new Error("connection reset");
  };
  const flaky = { ...models, DarkwebPage: flakyPage };

  const r1 = await readSource(source, deps(flaky, web));
  assert.equal(r1.error, "store_failed");
  const s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.readingSince, null);
  assert.equal(s.lastStatus, "error");
  assert.equal(s.failures, 1);
  assert.equal(await models.DarkwebPage.countDocuments({ sourceUrl: WEB_URL }), 1);

  const r2 = await readSource(await models.DarkwebSource.findById(source._id), deps(models, web));
  assert.deepEqual(r2, { stored: 2, changed: 2, error: null });
  assert.equal(await models.Mention.countDocuments({ domainId: domain._id }), 2);
});

test("a failed hash write after the match leaves the item to be matched again, safely", async (t) => {
  const { models, domain, source } = await setup(t);
  const web = stubReader({ items: [item(1)], error: null });
  // The page upsert works; the hash write that follows the match fails (outage).
  let calls = 0;
  const flakyPage = Object.create(models.DarkwebPage);
  flakyPage.bulkWrite = async (ops, opts) => {
    calls += 1;
    if (calls > 1) throw new Error("connection reset");
    return models.DarkwebPage.bulkWrite(ops, opts);
  };
  const flaky = { ...models, DarkwebPage: flakyPage };

  const r1 = await readSource(source, deps(flaky, web));
  assert.equal(r1.error, "store_failed");
  assert.equal(calls, 2, "the hash write ran after the match");
  const s = await models.DarkwebSource.findById(source._id).lean();
  assert.equal(s.readingSince, null);
  assert.equal(s.failures, 1);
  assert.equal(await models.Mention.countDocuments({ domainId: domain._id }), 1);
  const events = await models.Event.countDocuments({ domainId: domain._id });
  assert.equal(events, 1);
  const page = await models.DarkwebPage.findOne({ sourceUrl: WEB_URL }).lean();
  assert.equal(page.textHash, undefined);

  const r2 = await readSource(await models.DarkwebSource.findById(source._id), deps(models, web));
  assert.deepEqual(r2, { stored: 1, changed: 1, error: null }, "still looks changed");
  assert.equal(await models.Mention.countDocuments({ domainId: domain._id }), 1);
  assert.equal(await models.Event.countDocuments({ domainId: domain._id }), events);
  const hashed = await models.DarkwebPage.findOne({ sourceUrl: WEB_URL }).lean();
  assert.match(hashed.textHash, /^[0-9a-f]{64}$/);

  const r3 = await readSource(await models.DarkwebSource.findById(source._id), deps(models, web));
  assert.equal(r3.changed, 0);
});

test("a source deleted while its read is in flight leaves no items behind", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader(async () => {
    await models.DarkwebSource.deleteOne({ _id: source._id });
    return { items: [item(1), item(2)], error: null };
  });
  const r = await readSource(source, deps(models, web));
  assert.equal(r.stored, 0);
  assert.equal(await models.DarkwebPage.countDocuments({ sourceUrl: WEB_URL }), 0);
  assert.equal(await models.Mention.countDocuments(), 0);
  assert.equal(await models.DarkwebSource.countDocuments(), 0, "no row recreated");
});

test("items stored while the source is deleted are removed afterwards", async (t) => {
  const { models, source } = await setup(t);
  const web = stubReader({ items: [item(1), item(2)], error: null });
  // Deleting between the existence check and the source update: simulated by a
  // match step that deletes the source (it runs after the items are written).
  const matchItems = async () => {
    await models.DarkwebSource.deleteOne({ _id: source._id });
    return { mentions: 0, events: 0 };
  };
  await readSource(source, deps(models, web, { matchItems }));
  assert.equal(await models.DarkwebPage.countDocuments({ sourceUrl: WEB_URL }), 0);
  assert.equal(await models.DarkwebSource.countDocuments(), 0);
});

test("ensureBuiltinSources creates one ransomlook row and keeps the admin's toggle", async (t) => {
  const models = await withDb(t);
  await ensureBuiltinSources({ models, enabled: true });
  await ensureBuiltinSources({ models, enabled: true });
  const rows = await models.DarkwebSource.find({ kind: "ransomlook" }).lean();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].url, ENDPOINT);
  assert.equal(rows[0].builtin, true);
  assert.equal(rows[0].enabled, true);

  await models.DarkwebSource.updateOne({ _id: rows[0]._id }, { enabled: false });
  await ensureBuiltinSources({ models, enabled: true });
  const again = await models.DarkwebSource.find({ kind: "ransomlook" }).lean();
  assert.equal(again.length, 1);
  assert.equal(again[0].enabled, false, "the admin's toggle wins");
});

test("ensureBuiltinSources creates the row disabled when RANSOMLOOK_ENABLED is false", async (t) => {
  const models = await withDb(t);
  await ensureBuiltinSources({ models, enabled: false });
  const row = await models.DarkwebSource.findOne({ url: ENDPOINT }).lean();
  assert.equal(row.enabled, false);
  assert.equal(row.builtin, true);
});

test("RANSOMLOOK_ENABLED=false turns an existing ransomlook row off on every boot", async (t) => {
  const models = await withDb(t);
  await ensureBuiltinSources({ models, enabled: true });
  await ensureBuiltinSources({ models, enabled: false });
  const rows = await models.DarkwebSource.find({ kind: "ransomlook" }).lean();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].enabled, false, "the environment switch wins when it says off");
  // Back to true: the row stays as it is until an admin turns it on.
  await ensureBuiltinSources({ models, enabled: true });
  assert.equal((await models.DarkwebSource.findOne({ url: ENDPOINT }).lean()).enabled, false);
});
