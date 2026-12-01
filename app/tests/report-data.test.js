require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { seedReport } = require("./helpers/report-fixture");
const { buildReport } = require("../src/services/reports/data");
const { periodFromKey } = require("../src/services/reports/periods");

const NOV = periodFromKey("2026-11", "UTC");
const NOW = new Date("2026-12-01T08:00:00Z");

test("new lookalikes: only this account, this period, no baseline; most severe first", async (t) => {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  assert.deepEqual(
    r.lookalikes.rows.map((x) => x.lookalike),
    ["acme-corp-login.com", "acrne-corp.com", "acme-corp.net", "northwind-pay.com"]
  );
  assert.equal(r.lookalikes.total, 4);
  assert.deepEqual(r.lookalikes.bySeverity, { critical: 1, high: 1, medium: 1, low: 1 });
  assert.equal(r.lookalikes.severe, 2);
  assert.equal(r.lookalikes.liveNow, 1, "inactive does not count as live");
  assert.equal(r.lookalikes.stoppedResolving, 1, "two gone events for one sighting count once");
  const first = r.lookalikes.rows[0];
  assert.equal(first.domain, "acme-corp.com");
  assert.equal(first.detectHours, 10);
  assert.equal(first.registrar, "Njalla");
  assert.equal(first.resolves, true);
  assert.equal(first.loginForm, true);
  assert.deepEqual(
    r.lookalikes.perDomain.map((d) => [d.domain, d.new, d.severe, d.live, d.medianDetectHours]),
    [
      ["acme-corp.com", 3, 2, 1, 53],
      ["northwind.com", 1, 0, 0, 1440],
    ]
  );
});

test("time to detect: median, 90th percentile, share within a day, buckets, coverage", async (t) => {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  assert.deepEqual(r.detection, {
    known: 3,
    total: 4,
    medianHours: 96,
    p90Hours: 1440,
    within24h: 1,
    buckets: { day: 1, week: 1, month: 0, over: 1 },
  });
});

test("takedowns are empty today, posture trend and actions come from their logs", async (t) => {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  assert.equal(r.takedowns, null);
  assert.equal(r.posture[0].domain, "acme-corp.com");
  assert.equal(r.posture[0].start, "D");
  assert.equal(r.posture[0].end, "B");
  assert.equal(r.posture[0].points.length, 2);
  assert.equal(r.posture[1].end, null);
  assert.deepEqual(r.actions.sightings, { dismiss: 2, ignore: 0, reopen: 1 });
  assert.deepEqual(r.actions.mentions, { dismiss: 1, reopen: 0 });
  assert.deepEqual(r.actions.stateToday, { open: 2, dismissed: 1, ignored: 1 });
});

test("full edition lists the period's leak mentions, without excerpts", async (t) => {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  assert.equal(r.leaks.total, 2);
  assert.deepEqual(r.leaks.bySource, {
    ransomware: 0,
    telegram: 0,
    web: 0,
    onion: 0,
    darkweb: 1,
    hibp: 1,
  });
  assert.deepEqual(r.leaks.rows[0], {
    domain: "acme-corp.com",
    source: "darkweb",
    sourceRef: "http://leakforumxyz.onion/t/1",
    firstSeenAt: new Date("2026-11-15T00:00:00Z"),
    severity: "critical",
    matchedTerms: ["acmepay"],
    state: "open",
  });
  assert.ok(!JSON.stringify(r).includes("excerpt"));
});

test("shareable edition carries no leak data and never reads the mentions", async (t) => {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const find = t.mock.method(m.Mention, "find");
  const r = await buildReport({ user, period: NOV, edition: "shareable", lang: "fr", now: NOW });
  assert.equal(find.mock.callCount(), 0);
  assert.equal("leaks" in r, false);
  assert.equal("mentions" in r.actions, false);
  const text = JSON.stringify(r);
  for (const leak of ["AcmeBreach", "leakforumxyz", "acmepay", "hibp", "darkweb"])
    assert.ok(!text.includes(leak), leak);
  assert.equal(r.edition, "shareable");
  assert.equal(r.lang, "fr");
  assert.equal(r.lookalikes.total, 4, "the rest of the report is the same");
});

test("an account with no domains still gets a report with empty sections", async (t) => {
  const m = await withDb(t);
  const user = await m.User.create({ email: "e@example.com", passwordHash: "x" });
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  assert.equal(r.lookalikes.total, 0);
  assert.equal(r.detection.medianHours, null);
  assert.deepEqual(r.posture, []);
  assert.equal(r.leaks.total, 0);
});
