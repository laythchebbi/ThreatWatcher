require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { STRINGS, formatter } = require("../src/services/reports/i18n");
const { periodFromKey } = require("../src/services/reports/periods");

const NBSP = "\u00a0";

test("every string exists in English and French", () => {
  assert.deepEqual(Object.keys(STRINGS.fr).sort(), Object.keys(STRINGS.en).sort());
  for (const lang of ["en", "fr"])
    for (const [k, v] of Object.entries(STRINGS[lang])) assert.ok(String(v).length, `${lang}.${k}`);
});

test("no em or en dash and no arrow in any report string", () => {
  for (const lang of ["en", "fr"])
    for (const [k, v] of Object.entries(STRINGS[lang]))
      assert.doesNotMatch(String(v), /[‒-―←-⇿]|--|->/, `${lang}.${k}`);
});

test("French follows Quebec spacing: no-break space before a colon, none before ; ! ?", () => {
  for (const [k, v] of Object.entries(STRINGS.fr)) {
    assert.doesNotMatch(v, / :/, `fr.${k} has a plain space before a colon`);
    assert.doesNotMatch(v, /\s[;!?]/, `fr.${k} has a space before ; ! or ?`);
    assert.doesNotMatch(v, /«[^\u00a0]|[^\u00a0]»/, `fr.${k} guillemets need no-break spaces`);
  }
});

test("numbers, percents and durations use each language's conventions", () => {
  const en = formatter("en");
  const fr = formatter("fr");
  assert.equal(en.num(12345.6, 1), "12,345.6");
  assert.equal(fr.num(12345.6, 1).replace(/[\u202f\u00a0]/g, " "), "12 345,6");
  assert.equal(en.pct(0.456), "46%");
  assert.equal(fr.pct(0.456), `46${NBSP}%`);
  assert.equal(en.duration(5.25), "5.3 h");
  assert.equal(fr.duration(5.25), `5,3${NBSP}h`);
  assert.equal(en.duration(84), "3.5 days");
  assert.equal(fr.duration(84), `3,5${NBSP}jours`);
  assert.equal(en.duration(24 * 400), "400 days");
  assert.equal(en.duration(null), "n/a");
  assert.equal(fr.duration(null), "n.d.");
});

test("dates: long form per language, '1er' for the first of the month in French", () => {
  const d = new Date("2026-11-01T12:00:00Z");
  assert.equal(formatter("en").date(d, "UTC"), "November 1, 2026");
  assert.equal(formatter("fr").date(d, "UTC"), `1er${NBSP}novembre 2026`);
  assert.equal(
    formatter("fr").date(new Date("2026-11-30T12:00:00Z"), "UTC"),
    `30${NBSP}novembre 2026`
  );
  assert.equal(formatter("en").isoDate(d), "2026-11-01");
});

test("period titles and ranges", () => {
  const m = periodFromKey("2026-11", "America/Toronto");
  const q = periodFromKey("2026-Q4", "UTC");
  assert.equal(formatter("en").periodName(m), "November 2026");
  assert.equal(formatter("fr").periodName(m), "novembre 2026");
  assert.equal(formatter("en").periodName(q), "Q4 2026");
  assert.equal(formatter("fr").periodName(q), "4e trimestre 2026");
  assert.equal(formatter("fr").periodName(periodFromKey("2027-Q1", "UTC")), "1er trimestre 2027");
  assert.equal(formatter("en").range(m), "November 1, 2026 to November 30, 2026");
  assert.equal(formatter("fr").range(m), `du 1er${NBSP}novembre 2026 au 30${NBSP}novembre 2026`);
  assert.equal(formatter("fr").t("footerPage", { i: 2, n: 3 }), "Page 2 de 3");
});
