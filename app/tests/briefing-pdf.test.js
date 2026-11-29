require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { png } = require("./helpers/png");
const { domainToASCII } = require("node:url");
const { buildCard } = require("../src/services/briefing/card");
const { renderPdf } = require("../src/services/briefing/pdf");

const NOW = new Date("2026-11-29T12:00:00Z");
const PNG = png(4, 3);
const sighting = {
  lookalike: "acmecorp.com",
  dns: { mx: ["mx.example"] },
  http: { hasPasswordForm: true, brandTermFound: true },
  cert: { fingerprint256: "ab" },
  rdap: { registeredAt: new Date("2026-11-20T00:00:00Z") },
};
const card = (lang, extra = {}) =>
  buildCard({
    sighting,
    domain: { name: "acme-corp.com" },
    user: { company: "Acme Corp", briefingReportTo: "security@acme-corp.com" },
    lang,
    now: NOW,
    ...extra,
  });

const pages = (buf) => buf.toString("latin1").match(/\/Type \/Page\b/g).length;

test("one card is a one-page PDF with the three fonts embedded and no standard fonts", async () => {
  const buf = await renderPdf([card("en")]);
  const raw = buf.toString("latin1");
  assert.equal(raw.slice(0, 5), "%PDF-");
  assert.equal(pages(buf), 1);
  for (const f of ["IBMPlexSans-Regular", "IBMPlexSans-SemiBold", "JetBrainsMono-Bold"])
    assert.match(raw, new RegExp(`/BaseFont /[A-Z]{6}\\+${f}`), f);
  assert.equal((raw.match(/\/FontFile2/g) || []).length, 3);
  assert.doesNotMatch(raw, /Helvetica|Times-Roman|Courier/);
});

test("both languages give two pages and the metadata names no generator", async () => {
  const buf = await renderPdf([card("en"), card("fr")]);
  assert.equal(pages(buf), 2);
  const raw = buf.toString("latin1");
  assert.doesNotMatch(raw, /PDFKit/i);
  assert.match(raw, /\/Producer \d+ 0 R/);
  assert.match(raw, /\(Threat Watcher\)/);
  assert.match(raw, /\/Lang \(en\)/);
});

test("a screenshot is drawn as an image; without one there is none", async () => {
  const shot = {
    type: "image/png",
    bytes: PNG,
    dataUri: "",
    takenAt: new Date("2026-11-28T00:00:00Z"),
  };
  const buf = await renderPdf([card("en", { screenshot: { ...shot, bytes: png(1280, 800) } })]);
  const withShot = buf.toString("latin1");
  assert.match(withShot, /\/Subtype \/Image/);
  assert.equal(
    pages(buf),
    1,
    "the screenshot sits beside the tells, so the card stays on one page"
  );
  const without = (await renderPdf([card("en")])).toString("latin1");
  assert.doesNotMatch(without, /\/Subtype \/Image/);
});

test("a Cyrillic homoglyph card renders", async () => {
  const c = buildCard({
    sighting: { lookalike: domainToASCII("аcme-corp.com"), dns: {}, http: {} },
    domain: { name: "acme-corp.com" },
    user: {},
    lang: "fr",
    now: NOW,
  });
  const buf = await renderPdf([c]);
  assert.equal(pages(buf), 1);
});
