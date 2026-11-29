require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { nis2Deadlines, addMonthUtc, addYearsUtc } = require("../src/services/compliance/timeline");

const iso = (d) => d.toISOString();

test("early warning at +24 h, notification at +72 h, final report one month after that", () => {
  const d = nis2Deadlines(new Date("2026-03-10T14:30:00Z"));
  assert.equal(iso(d.earlyWarning), "2026-03-11T14:30:00.000Z");
  assert.equal(iso(d.notification), "2026-03-13T14:30:00.000Z");
  assert.equal(iso(d.finalReport), "2026-04-13T14:30:00.000Z");
});

test("one calendar month clamps to the last day of a shorter month", () => {
  assert.equal(iso(addMonthUtc(new Date("2026-01-31T10:00:00Z"))), "2026-02-28T10:00:00.000Z");
  assert.equal(iso(addMonthUtc(new Date("2028-01-31T10:00:00Z"))), "2028-02-29T10:00:00.000Z");
  assert.equal(iso(addMonthUtc(new Date("2026-03-31T23:59:00Z"))), "2026-04-30T23:59:00.000Z");
  assert.equal(iso(addMonthUtc(new Date("2026-12-15T00:00:00Z"))), "2027-01-15T00:00:00.000Z");
});

test("a 72 h notification that crosses the month end still gets one calendar month", () => {
  const d = nis2Deadlines(new Date("2026-01-29T12:00:00Z"));
  assert.equal(iso(d.notification), "2026-02-01T12:00:00.000Z");
  assert.equal(iso(d.finalReport), "2026-03-01T12:00:00.000Z");
});

test("five years for the Law 25 register keeps the day, and 29 February becomes 28", () => {
  assert.equal(iso(addYearsUtc(new Date("2026-11-29T00:00:00Z"), 5)), "2031-11-29T00:00:00.000Z");
  assert.equal(iso(addYearsUtc(new Date("2028-02-29T00:00:00Z"), 5)), "2033-02-28T00:00:00.000Z");
});
