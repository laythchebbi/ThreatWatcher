require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { toCsv, cell } = require("../src/services/compliance/csv");

const BOM = "\uFEFF";

test("English uses commas, French semicolons; both start with a BOM and end lines with CRLF", () => {
  const en = toCsv(["A", "B"], [["1", "2"]], "en");
  assert.equal(en, `${BOM}A,B\r\n1,2\r\n`);
  const fr = toCsv(["A", "B"], [["1", "2"]], "fr");
  assert.equal(fr, `${BOM}A;B\r\n1;2\r\n`);
});

test("cells holding the separator, a quote or a newline are quoted", () => {
  assert.equal(cell('say "hi"', ","), '"say ""hi"""');
  assert.equal(cell("a,b", ","), '"a,b"');
  assert.equal(cell("a,b", ";"), "a,b");
  assert.equal(cell("a;b", ";"), '"a;b"');
  assert.equal(cell("two\nlines", ","), '"two\nlines"');
});

test("a cell that a spreadsheet would run as a formula gets a leading apostrophe", () => {
  for (const v of ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"]) {
    assert.ok(cell(v, ",").replace(/^"/, "").startsWith("'"), JSON.stringify(v));
  }
  assert.equal(cell("acme.com", ","), "acme.com");
});

test("dates are ISO 8601 in UTC, empty values are empty, booleans and numbers are text", () => {
  assert.equal(cell(new Date("2026-11-29T08:05:00Z"), ","), "2026-11-29T08:05:00Z");
  assert.equal(cell(null, ","), "");
  assert.equal(cell(undefined, ","), "");
  assert.equal(cell(0.5, ","), "0.5");
  assert.equal(cell(["a", "b"], ","), '"a, b"');
});
