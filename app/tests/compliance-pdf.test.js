require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { buildSummary } = require("../src/services/compliance/summary");
const { renderPdf } = require("../src/services/compliance/pdf");
const { BANNED, FRAMEWORK_IDS } = require("../src/services/compliance/frameworks");

const AT = new Date("2026-11-10T09:00:00Z");
const DOMAIN = { _id: "d1", name: "acme.com", posture: { checkedAt: AT, grade: "B" } };
const DATA = {
  period: { fromLabel: "2026-09-01", toLabel: "2026-11-29" },
  domains: [DOMAIN],
  sightings: [
    {
      domainId: "d1",
      lookalike: "acme-login.com",
      firstSeenAt: AT,
      severity: "critical",
      dns: { mx: ["mx"] },
      http: { hasPasswordForm: true },
    },
    { domainId: "d1", lookalike: "acme-pay.com", firstSeenAt: AT, severity: "low" },
  ],
  events: [
    {
      _id: "e1",
      domainId: "d1",
      kind: "page_mimics_login",
      severity: "critical",
      at: AT,
      payload: { lookalike: "acme-login.com" },
    },
    {
      _id: "e2",
      domainId: "d1",
      kind: "dns_live",
      severity: "low",
      at: AT,
      payload: { lookalike: "acme-pay.com" },
    },
  ],
  mentions: [
    {
      _id: "m1",
      domainId: "d1",
      source: "hibp",
      sourceRef: "hibp:X",
      firstSeenAt: AT,
      matchedTerms: ["acme.com"],
    },
  ],
  states: new Map(),
  truncated: false,
};
const META = { account: "Acme Inc.", generatedAt: new Date("2026-11-29T12:00:00Z") };

/** Every string in the model, however deep. */
function strings(v) {
  if (typeof v === "string") return [v];
  if (Array.isArray(v)) return v.flatMap(strings);
  if (v && typeof v === "object") return Object.values(v).flatMap(strings);
  return [];
}

test("the summary has one section per framework with counts, limits and the dated reference", () => {
  const s = buildSummary(DATA, "en", META);
  assert.deepEqual(
    s.sections.map((x) => x.id),
    FRAMEWORK_IDS
  );
  assert.match(s.statement, /support evidence for/);
  assert.match(s.statement, /do not show that any requirement is met/);
  const pci = s.sections[0];
  assert.deepEqual(
    pci.counts.find(([k]) => /Lookalikes detected/.test(k)),
    ["Lookalikes detected", "2"]
  );
  assert.deepEqual(
    pci.counts.find(([k]) => /password form/.test(k)),
    ["With a password form", "1"]
  );
  const nis2 = s.sections[2];
  assert.deepEqual(nis2.counts[0], ["Candidate detections (high or critical)", "1"]);
  for (const x of s.sections) {
    assert.match(x.source, /2026-11-29/);
    assert.match(x.file, /_2026-09-01_2026-11-29_en\.csv$/);
    assert.ok(x.limits.length > 20);
  }
  assert.ok(s.meta.some(([k, v]) => k === "Period (UTC)" && v === "2026-09-01 to 2026-11-29"));
  assert.ok(s.meta.some(([, v]) => v === "Acme Inc."));
});

test("French summary is in French and neither language says compliant", () => {
  const fr = buildSummary(DATA, "fr", META);
  assert.match(fr.title, /Sommaire/);
  assert.match(fr.statement, /appuient la preuve/);
  assert.ok(fr.meta.some(([k, v]) => k === "Période (UTC)" && v === "2026-09-01 au 2026-11-29"));
  for (const lang of ["en", "fr"]) {
    for (const s of strings(buildSummary({ ...DATA, truncated: true }, lang, META))) {
      assert.doesNotMatch(s, BANNED, s);
      assert.doesNotMatch(s, /[\u2013\u2014\u2192]/, `dash or arrow in: ${s}`);
    }
  }
});

test("a cut-off export says so", () => {
  const s = buildSummary({ ...DATA, truncated: true }, "en", META);
  assert.match(s.notes.join(" "), /20,000|20 000/);
  assert.equal(buildSummary(DATA, "en", META).notes.length, 0);
});

test("the PDF embeds the app's fonts and names Threat Watcher as producer", async () => {
  for (const lang of ["en", "fr"]) {
    const pdf = await renderPdf(buildSummary(DATA, lang, META));
    assert.ok(Buffer.isBuffer(pdf));
    const raw = pdf.toString("latin1");
    assert.ok(raw.startsWith("%PDF-"), "PDF header");
    assert.match(raw.slice(-32), /%%EOF\s*$/);
    assert.match(raw, /\/FontFile2/, "TrueType font program embedded");
    assert.match(raw, /IBMPlexSans/);
    assert.match(raw, /JetBrainsMono/);
    assert.doesNotMatch(raw, /Helvetica|Times-Roman|Courier/, "no standard 14 fallback");
    assert.doesNotMatch(raw, /PDFKit/, "no generator name in metadata");
    const ref = raw.match(/\/Producer (\d+) 0 R/);
    assert.ok(ref, "Producer entry");
    assert.ok(raw.includes(`\n${ref[1]} 0 obj\n(Threat Watcher)\n`), "Producer is Threat Watcher");
    assert.ok((raw.match(/\/Type \/Page\b/g) || []).length >= 2, "several pages");
  }
});
