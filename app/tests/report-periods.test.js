require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  zonedTime,
  lastCompletePeriod,
  periodFromKey,
  reportDueAt,
  isDue,
} = require("../src/services/reports/periods");

const iso = (d) => d.toISOString();

test("zonedTime turns a local wall time into the right instant, DST included", () => {
  assert.equal(iso(zonedTime(2026, 11, 1, 0, "UTC")), "2026-11-01T00:00:00.000Z");
  // Toronto: EDT (UTC-4) until 2026-11-01 02:00, EST (UTC-5) after.
  assert.equal(iso(zonedTime(2026, 11, 1, 0, "America/Toronto")), "2026-11-01T04:00:00.000Z");
  assert.equal(iso(zonedTime(2026, 12, 1, 0, "America/Toronto")), "2026-12-01T05:00:00.000Z");
  assert.equal(iso(zonedTime(2026, 7, 1, 8, "Africa/Tunis")), "2026-07-01T07:00:00.000Z");
  assert.equal(iso(zonedTime(2027, 1, 1, 0, "Asia/Kolkata")), "2026-12-31T18:30:00.000Z");
});

test("the last complete month is the one before the local current month", () => {
  const p = lastCompletePeriod("monthly", new Date("2026-12-01T03:00:00Z"), "America/Toronto");
  // 03:00Z on Dec 1 is still Nov 30 in Toronto, so October is the last complete month.
  assert.equal(p.key, "2026-10");
  const q = lastCompletePeriod("monthly", new Date("2026-12-01T06:00:00Z"), "America/Toronto");
  assert.equal(q.key, "2026-11");
  assert.equal(iso(q.start), "2026-11-01T04:00:00.000Z");
  assert.equal(iso(q.end), "2026-12-01T05:00:00.000Z");
  assert.equal(q.cadence, "monthly");
  assert.equal(q.tz, "America/Toronto");
});

test("January reports December of the previous year", () => {
  const p = lastCompletePeriod("monthly", new Date("2027-01-15T12:00:00Z"), "UTC");
  assert.equal(p.key, "2026-12");
  assert.equal(iso(p.start), "2026-12-01T00:00:00.000Z");
  assert.equal(iso(p.end), "2027-01-01T00:00:00.000Z");
});

test("quarters run Jan-Mar, Apr-Jun, Jul-Sep, Oct-Dec", () => {
  assert.equal(
    lastCompletePeriod("quarterly", new Date("2026-11-29T12:00:00Z"), "UTC").key,
    "2026-Q3"
  );
  const p = lastCompletePeriod("quarterly", new Date("2027-01-02T12:00:00Z"), "UTC");
  assert.equal(p.key, "2026-Q4");
  assert.equal(iso(p.start), "2026-10-01T00:00:00.000Z");
  assert.equal(iso(p.end), "2027-01-01T00:00:00.000Z");
  assert.equal(
    lastCompletePeriod("quarterly", new Date("2026-04-01T12:00:00Z"), "UTC").key,
    "2026-Q1"
  );
});

test("periodFromKey rebuilds a period and rejects nonsense", () => {
  assert.deepEqual(
    periodFromKey("2026-11", "UTC"),
    lastCompletePeriod("monthly", new Date("2026-12-05T00:00:00Z"), "UTC")
  );
  assert.equal(periodFromKey("2026-Q2", "UTC").key, "2026-Q2");
  assert.equal(periodFromKey("2026-13", "UTC"), null);
  assert.equal(periodFromKey("2026-Q5", "UTC"), null);
  assert.equal(periodFromKey("x", "UTC"), null);
});

test("a report is due at 08:00 local on the first day after the period", () => {
  const p = periodFromKey("2026-11", "America/Toronto");
  assert.equal(iso(reportDueAt(p)), "2026-12-01T13:00:00.000Z");
  const user = {
    emailVerifiedAt: new Date(),
    timezone: "America/Toronto",
    reports: { cadence: "monthly", lastPeriod: "2026-10" },
  };
  assert.equal(isDue(user, new Date("2026-12-01T12:59:00Z")), null);
  assert.equal(isDue(user, new Date("2026-12-01T13:00:00Z"))?.key, "2026-11");
  assert.equal(
    isDue(
      { ...user, reports: { ...user.reports, lastPeriod: "2026-11" } },
      new Date("2026-12-02T00:00:00Z")
    ),
    null
  );
  assert.equal(
    isDue({ ...user, reports: { cadence: "off" } }, new Date("2026-12-02T00:00:00Z")),
    null
  );
  assert.equal(isDue({ ...user, emailVerifiedAt: null }, new Date("2026-12-02T00:00:00Z")), null);
});
