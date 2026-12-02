const { test } = require("node:test");
const assert = require("node:assert/strict");
const { touchVisit, IDLE_MS, THROTTLE_MS } = require("../src/lib/visit");

const t0 = new Date("2026-11-01T10:00:00Z");

test("the first request ever only records lastSeenAt", () => {
  assert.deepEqual(touchVisit({}, t0), { lastSeenAt: t0 });
});

test("requests inside the throttle write nothing", () => {
  assert.equal(touchVisit({ lastSeenAt: new Date(+t0 - 30_000) }, t0), null);
  assert.equal(THROTTLE_MS, 60_000);
});

test("activity within the same visit moves lastSeenAt only", () => {
  assert.deepEqual(touchVisit({ lastSeenAt: new Date(+t0 - 5 * 60_000) }, t0), { lastSeenAt: t0 });
});

test("after 30 idle minutes a new visit starts and remembers when the last one ended", () => {
  const old = new Date(+t0 - 2 * 3600_000);
  assert.deepEqual(touchVisit({ lastSeenAt: old }, t0), { lastSeenAt: t0, prevVisitAt: old });
  assert.equal(IDLE_MS, 30 * 60_000);
});
