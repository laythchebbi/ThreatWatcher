require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const { snapshotPostures, postureTrend } = require("../src/services/reports/posture-history");

const d = (s) => new Date(`${s}T12:00:00Z`);
const posture = (at, grade) => ({ checkedAt: d(at), grade, findings: [`f-${grade}`] });

test("snapshots copy each new posture check once", async (t) => {
  const m = await withDb(t);
  const user = await m.User.create({ email: "s@example.com", passwordHash: "x" });
  const a = await m.Domain.create({
    userId: user._id,
    name: "a.com",
    posture: posture("2026-11-03", "D"),
  });
  await m.Domain.create({ userId: user._id, name: "b.com" }); // never checked
  assert.equal(await snapshotPostures(), 1);
  assert.equal(await snapshotPostures(), 0, "same check is not copied twice");
  await m.Domain.updateOne({ _id: a._id }, { $set: { posture: posture("2026-11-10", "B") } });
  assert.equal(await snapshotPostures(), 1);
  const rows = await m.PostureSnapshot.find({ domainId: a._id }).sort({ checkedAt: 1 }).lean();
  assert.deepEqual(
    rows.map((r) => r.grade),
    ["D", "B"]
  );
  assert.equal(String(rows[0].userId), String(user._id));
});

test("the trend gives the grade at the start, each check in the period and the end", async (t) => {
  const m = await withDb(t);
  const user = await m.User.create({ email: "s@example.com", passwordHash: "x" });
  const a = await m.Domain.create({
    userId: user._id,
    name: "a.com",
    posture: posture("2026-12-02", "A"),
  });
  const b = await m.Domain.create({
    userId: user._id,
    name: "b.com",
    posture: posture("2026-11-20", "C"),
  });
  const c = await m.Domain.create({ userId: user._id, name: "c.com" });
  const snap = (domainId, at, grade) =>
    m.PostureSnapshot.create({ userId: user._id, domainId, checkedAt: d(at), grade });
  await snap(a._id, "2026-10-27", "F");
  await snap(a._id, "2026-11-05", "D");
  await snap(a._id, "2026-11-19", "B");
  await snap(a._id, "2026-12-02", "A"); // after the period
  await m.Event.create({
    userId: user._id,
    domainId: a._id,
    kind: "posture_weak",
    severity: "low",
    at: d("2026-11-05"),
  });

  const start = new Date("2026-11-01T00:00:00Z");
  const end = new Date("2026-12-01T00:00:00Z");
  const trend = await postureTrend([a, b, c], start, end);
  assert.deepEqual(trend[0], {
    domain: "a.com",
    start: "F",
    end: "B",
    points: [
      { at: d("2026-11-05"), grade: "D" },
      { at: d("2026-11-19"), grade: "B" },
    ],
    weakEvents: 1,
    earlier: true,
  });
  // b.com has no snapshot: the current posture, checked inside the period, is the only point.
  assert.deepEqual(trend[1], {
    domain: "b.com",
    start: null,
    end: "C",
    points: [{ at: d("2026-11-20"), grade: "C" }],
    weakEvents: 0,
    earlier: false,
  });
  assert.equal(trend[2].end, null);
  assert.equal(trend[2].start, null);
});

test("dismiss, ignore and reopen are logged with a date", async (t) => {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "l@example.com", password: "correct horse battery" });
  const user = await m.User.findOne({ email: "l@example.com" });
  const domain = await m.Domain.create({ userId: user._id, name: "acme.com" });
  const s = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acrne.com",
  });
  const mention = await m.Mention.create({
    userId: user._id,
    domainId: domain._id,
    source: "hibp",
    sourceRef: "hibp:Acme",
    excerptHash: "h",
  });
  const json = { headers: { accept: "application/json" } };
  for (const action of ["dismiss", "reopen", "ignore"])
    assert.equal(
      (await app.post(`/domains/${domain._id}/sightings/${s._id}/${action}`, {}, json)).status,
      200
    );
  assert.equal(
    (await app.post(`/domains/${domain._id}/mentions/${mention._id}/dismiss`, {}, json)).status,
    200
  );

  const rows = await m.ActionLog.find({ userId: user._id }).sort({ at: 1, _id: 1 }).lean();
  assert.deepEqual(
    rows.map((r) => [r.subject, r.action, r.label]),
    [
      ["sighting", "dismiss", "acrne.com"],
      ["sighting", "reopen", "acrne.com"],
      ["sighting", "ignore", "acrne.com"],
      ["mention", "dismiss", "hibp:Acme"],
    ]
  );
  assert.ok(rows.every((r) => r.at instanceof Date && String(r.domainId) === String(domain._id)));
});
