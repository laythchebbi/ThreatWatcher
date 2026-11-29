require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { seedReport } = require("./helpers/report-fixture");
const { buildReport } = require("../src/services/reports/data");
const { periodFromKey } = require("../src/services/reports/periods");
const { lookalikesCsv, summaryCsv, cell } = require("../src/services/reports/csv");

const NOV = periodFromKey("2026-11", "UTC");
const NOW = new Date("2026-12-01T08:00:00Z");
const BOM = "\ufeff";

async function report(t, edition, lang) {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  return buildReport({ user, period: NOV, edition, lang, now: NOW });
}

test("cells that a spreadsheet would run as a formula are defused, quotes are escaped", () => {
  assert.equal(cell("=HYPERLINK(1)", ","), "'=HYPERLINK(1)");
  assert.equal(cell("+1", ","), "'+1");
  assert.equal(cell("-1", ","), "'-1");
  assert.equal(cell("@SUM", ","), "'@SUM");
  assert.equal(cell("\tx", ","), "'\tx");
  assert.equal(cell('a "b", c', ","), '"a ""b"", c"');
  assert.equal(cell("a;b", ";"), '"a;b"');
  assert.equal(cell("a;b", ","), "a;b");
  assert.equal(cell("line\nbreak", ","), '"line\nbreak"');
  assert.equal(cell(null, ","), "");
});

test("English lookalikes CSV: BOM, commas, ISO dates, one row per new lookalike", async (t) => {
  const csv = lookalikesCsv(await report(t, "full", "en"));
  assert.ok(csv.startsWith(BOM));
  const lines = csv.slice(1).trim().split("\r\n");
  assert.equal(
    lines[0],
    "watched_domain,lookalike,severity,first_seen_utc,registered_utc,time_to_detect_hours,registrar,resolves,login_form,state"
  );
  assert.equal(lines.length, 5);
  assert.equal(
    lines[1],
    "acme-corp.com,acme-corp-login.com,Critical,2026-11-03T12:00:00Z,2026-11-03T02:00:00Z,10,Njalla,yes,yes,Open"
  );
  assert.match(
    lines[3],
    /^acme-corp\.com,acme-corp\.net,Medium,2026-11-20T00:00:00Z,,,,no,no,Ignored$/
  );
});

test("French CSV: semicolons, decimal comma, French values", async (t) => {
  const r = await report(t, "full", "fr");
  r.lookalikes.rows[0].detectHours = 10.5;
  const lines = lookalikesCsv(r).slice(1).trim().split("\r\n");
  assert.match(lines[0], /^domaine_surveille;domaine_sosie;gravite;/);
  assert.equal(
    lines[1],
    "acme-corp.com;acme-corp-login.com;Critique;2026-11-03T12:00:00Z;2026-11-03T02:00:00Z;10,5;Njalla;oui;oui;Ouvert"
  );
});

test("summary CSV has every section; takedowns say they are not tracked", async (t) => {
  const csv = summaryCsv(await report(t, "full", "en"));
  const lines = csv.slice(1).trim().split("\r\n");
  assert.equal(lines[0], "section,domain,metric,value,note");
  const find = (re) => lines.filter((l) => re.test(l));
  assert.deepEqual(find(/^New lookalike domains,all,New,/), ["New lookalike domains,all,New,4,"]);
  assert.deepEqual(find(/^Time to detect,all,Median,/), ["Time to detect,all,Median,96,h"]);
  assert.deepEqual(find(/^Takedowns,all,Reported,/), ["Takedowns,all,Reported,,not tracked"]);
  assert.equal(find(/^Email posture trend,acme-corp\.com,Start,D/).length, 1);
  assert.equal(find(/^Email posture trend,acme-corp\.com,End,B/).length, 1);
  assert.equal(find(/^Actions taken,all,Lookalikes dismissed,2/).length, 1);
  assert.equal(find(/^Actions taken,all,Leak mentions dismissed,1/).length, 1);
  assert.equal(find(/^Leak mentions,all,Dark web,1/).length, 1);
});

test("shareable summary CSV has no leak rows", async (t) => {
  const csv = summaryCsv(await report(t, "shareable", "en"));
  assert.doesNotMatch(csv, /Leak|Dark web|Have I Been Pwned/);
  assert.match(csv, /Takedowns/);
});
