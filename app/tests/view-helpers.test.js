const { test } = require("node:test");
const assert = require("node:assert/strict");
const { caseLabel, fileNo, zuluNow } = require("../src/lib/view-helpers");

test("caseLabel pads to two digits and grows past 99", () => {
  assert.equal(caseLabel(1), "TARGET 01");
  assert.equal(caseLabel(12), "TARGET 12");
  assert.equal(caseLabel(100), "TARGET 100");
});

test("fileNo is TW- plus the last four hex characters of the id, upper case", () => {
  assert.equal(fileNo("6ae64f190209935fb970e5e9"), "TW-E5E9");
});

test("zuluNow prints hours and minutes in UTC with a Z", () => {
  assert.equal(zuluNow(new Date("2026-11-01T03:07:59Z")), "03:07Z");
});
