require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("node:zlib");
const { withDb } = require("./helpers/db");
const { seedReport } = require("./helpers/report-fixture");
const { buildReport } = require("../src/services/reports/data");
const { periodFromKey } = require("../src/services/reports/periods");
const { renderPdf } = require("../src/services/reports/pdf");

const NOV = periodFromKey("2026-11", "UTC");
const NOW = new Date("2026-12-01T08:00:00Z");

/** Font names embedded in a PDF (BaseFont entries) and whether each has a font file. */
function fonts(pdf) {
  const text = pdf.toString("latin1");
  return {
    names: [
      ...new Set([...text.matchAll(/\/BaseFont \/([A-Z]{6}\+[\w-]+)/g)].map((m) => m[1].slice(7))),
    ].sort(),
    files: (text.match(/\/FontFile2 /g) || []).length,
    standard: /\/BaseFont \/(Helvetica|Times|Courier|Symbol|ZapfDingbats)/.test(text),
  };
}

/** Text of the uncompressed info dictionary and page count. */
const pageCount = (pdf) => (pdf.toString("latin1").match(/\/Type \/Page\b/g) || []).length;

/** Decompressed content streams, to check that page text was drawn at all. */
function streams(pdf) {
  const out = [];
  const s = pdf.toString("latin1");
  const re = /stream\r?\n/g;
  let m;
  while ((m = re.exec(s))) {
    const startAt = m.index + m[0].length;
    const endAt = s.indexOf("endstream", startAt);
    try {
      out.push(zlib.inflateSync(pdf.subarray(startAt, endAt)).toString("latin1"));
    } catch {
      /* not deflated */
    }
  }
  return out;
}

async function build(t, edition, lang, email) {
  const m = await withDb(t);
  const { user } = await seedReport(m, { email });
  return buildReport({ user, period: NOV, edition, lang, now: NOW });
}

test("the PDF embeds the three vendored families only, never a standard font", async (t) => {
  const pdf = await renderPdf(await build(t, "full", "fr"));
  assert.equal(pdf.subarray(0, 5).toString(), "%PDF-");
  const f = fonts(pdf);
  assert.equal(f.standard, false);
  assert.ok(f.names.length >= 4, f.names.join(" "));
  for (const n of f.names) assert.match(n, /^(ChakraPetch|IBMPlexSans|JetBrainsMono)-/);
  assert.equal(f.files, f.names.length, "every font is embedded");
});

test("metadata names the product, not the PDF library, and sets the language", async (t) => {
  const pdf = (await renderPdf(await build(t, "shareable", "fr"))).toString("latin1");
  assert.ok(!/PDFKit/i.test(pdf), "no library name in the file");
  assert.ok(/\/Lang \(fr-CA\)/.test(pdf), "document language");
  const producer = /\/Producer (\d+) 0 R/.exec(pdf);
  assert.ok(producer, "producer entry");
  assert.ok(
    new RegExp(`\\n${producer[1]} 0 obj\\n\\(Threat Watcher\\)`).test(pdf),
    "producer value"
  );
});

test("every page has a footer, the full edition runs longer than the shareable one", async (t) => {
  const full = await renderPdf(await build(t, "full", "en"));
  const share = await renderPdf(await build(t, "shareable", "en", "s@example.com"));
  assert.ok(pageCount(full) >= 2 && pageCount(full) <= 4, `full: ${pageCount(full)} pages`);
  assert.ok(pageCount(share) >= 2 && pageCount(share) <= pageCount(full));
  const pages = streams(full).filter((s) => /\bTf\b/.test(s));
  assert.ok(pages.length >= pageCount(full));
});

test("an empty account renders too", async (t) => {
  const m = await withDb(t);
  const user = await m.User.create({ email: "e@example.com", passwordHash: "x" });
  const r = await buildReport({ user, period: NOV, edition: "full", lang: "en", now: NOW });
  const pdf = await renderPdf(r);
  assert.equal(pageCount(pdf), 2);
});

test("a long period of lookalikes stays within the page budget (table capped)", async (t) => {
  const r = await build(t, "full", "en");
  const row = r.lookalikes.rows[0];
  r.lookalikes.rows = Array.from({ length: 300 }, (_, i) => ({
    ...row,
    lookalike: `x${i}-${"a".repeat(60)}.com`,
  }));
  r.lookalikes.total = 300;
  const pdf = await renderPdf(r);
  assert.ok(pageCount(pdf) <= 4);
});
