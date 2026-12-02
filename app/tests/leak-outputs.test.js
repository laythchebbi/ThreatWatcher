require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const ejs = require("ejs");
const { withDb } = require("./helpers/db");
const { seedReport } = require("./helpers/report-fixture");
const { buildReport } = require("../src/services/reports/data");
const { periodFromKey } = require("../src/services/reports/periods");
const { renderPdf } = require("../src/services/reports/pdf");
const { lookalikesCsv, summaryCsv } = require("../src/services/reports/csv");
const { buildRows } = require("../src/services/compliance/rows");
const { toCsv } = require("../src/services/compliance/csv");
const { collect } = require("../src/services/compliance/collect");
const { mentionSummary } = require("../src/mcp/shape");
const { LEAK_SOURCES, leakSourceLabel } = require("../src/lib/leak-sources");
const helpers = require("../src/lib/view-helpers");

const NOV = periodFromKey("2026-11", "UTC");
const NOW = new Date("2026-12-01T08:00:00Z");
const RAW_ONION = `${"a".repeat(56)}.onion`;
// A v3 label that reaches stored rows through a gateway host, a defanged form or a URL path.
const ADDR = "pz5dzw6xqhwxqtudnfavs5bshlgw7vl5o2lrwbsxtnt5lyfskafmwjqd";
const LABELS = {
  en: ["Ransomware leak site", "Telegram", "Web", "Onion", "Dark web", "Have I Been Pwned"],
  fr: [
    "Site de fuite rançongiciel",
    "Telegram",
    "Web",
    "Onion",
    "Web clandestin",
    "Have I Been Pwned",
  ],
};

test("labels are verbatim in both languages", () => {
  assert.deepEqual(LEAK_SOURCES, ["ransomware", "telegram", "web", "onion", "darkweb", "hibp"]);
  for (const lang of ["en", "fr"]) {
    assert.deepEqual(
      LEAK_SOURCES.map((s) => leakSourceLabel(s, lang)),
      LABELS[lang]
    );
  }
  assert.equal(leakSourceLabel("nope"), "Dark web");
});

async function seed(t) {
  const m = await withDb(t);
  const { user } = await seedReport(m);
  const acme = await m.Domain.findOne({ userId: user._id, name: "acme-corp.com" });
  const add = (sourceRef, source, day) =>
    m.Mention.create({
      userId: user._id,
      domainId: acme._id,
      source,
      sourceRef,
      excerptHash: sourceRef,
      excerpt: "seen at [onion address]",
      matchedTerms: ["acmepay"],
      severity: "high",
      firstSeenAt: new Date(`2026-11-${day}T00:00:00Z`),
    });
  await add("ransomlook:lockbit", "ransomware", "16");
  await add("https://t.me/leaks/42", "telegram", "17");
  await add("https://paste.example.org/p/9", "web", "18");
  await add("onion:fedcba", "onion", "19");
  await add(`darkweb:http://${RAW_ONION}/x`, "darkweb", "20");
  await add(`https://${ADDR}.onion.ly/x`, "web", "21");
  await add(`https://dir.example/go?to=${ADDR}[.]onion`, "web", "22");
  await add(`https://dir.example/site/${ADDR}.onion`, "web", "23");
  return { m, user };
}

function pdfText(pdf) {
  const r = spawnSync("pdftotext", ["-layout", "-", "-"], { input: pdf, maxBuffer: 1 << 26 });
  assert.ok(!r.error, "pdftotext not found: install poppler-utils (CI installs it)");
  assert.equal(r.status, 0, String(r.stderr));
  return r.stdout.toString("utf8");
}

test("report PDF, CSV and data label every source and print no onion address", async (t) => {
  const { user } = await seed(t);
  for (const lang of ["en", "fr"]) {
    const r = await buildReport({ user, period: NOV, edition: "full", lang, now: NOW });
    assert.deepEqual(r.leaks.bySource, {
      ransomware: 1,
      telegram: 1,
      web: 4,
      onion: 1,
      darkweb: 2,
      hibp: 1,
    });
    const text = pdfText(await renderPdf(r));
    const csv = summaryCsv(r) + lookalikesCsv(r);
    for (const label of ["ransomware", "telegram", "web", "onion", "darkweb", "hibp"].map((s) =>
      leakSourceLabel(s, lang)
    )) {
      assert.ok(text.includes(label), `${lang} pdf has ${label}`);
      assert.ok(csv.includes(label), `${lang} csv has ${label}`);
    }
    const flat = text.replace(/\s+/g, "");
    assert.ok(flat.includes("ransomlook:lockbit"));
    assert.ok(flat.includes("onion:fedcba"));
    assert.ok(flat.includes("t.me"));
    assert.doesNotMatch(text, /\.onion\b/, `${lang} pdf`);
    assert.doesNotMatch(csv, /\.onion\b/, `${lang} csv`);
    assert.ok(
      !flat.includes(ADDR) && !csv.includes(ADDR),
      `${lang} no gateway or defanged address`
    );
  }
});

test("compliance exports label every source and print no onion address", async (t) => {
  const { m, user } = await seed(t);
  const acme = await m.Domain.findOne({ userId: user._id, name: "acme-corp.com" });
  const mentions = await m.Mention.find({ userId: user._id });
  for (const x of mentions) {
    await m.Event.create({
      userId: user._id,
      domainId: acme._id,
      mentionId: x._id,
      kind: "leak_mention",
      severity: "high",
      at: new Date("2026-11-21T00:00:00Z"),
      payload: { source: x.source, sourceRef: x.sourceRef, matchedTerms: ["acmepay"] },
    });
  }
  const data = await collect(m, user._id, {
    from: new Date("2026-11-01T00:00:00Z"),
    to: new Date("2026-12-01T00:00:00Z"),
  });
  for (const lang of ["en", "fr"]) {
    let all = "";
    for (const id of ["pci", "iso", "nis2", "law25"]) {
      const { headers, rows } = buildRows(id, data, lang);
      all += toCsv(headers, rows, lang);
    }
    for (const s of ["ransomware", "telegram", "web", "onion"]) {
      assert.ok(all.includes(leakSourceLabel(s, lang)), `${lang} ${s}`);
    }
    assert.doesNotMatch(all, /\.onion\b/, `${lang} compliance`);
    assert.ok(!all.includes(ADDR), `${lang} compliance has no gateway or defanged address`);
  }
});

test("MCP mentionSummary keeps a known source and falls back to darkweb", () => {
  for (const s of LEAK_SOURCES) assert.equal(mentionSummary({ source: s }, "a.com", []).source, s);
  assert.equal(mentionSummary({ source: "weird" }, "a.com", []).source, "darkweb");
});

test("event-subject shows the label, not the raw source", async () => {
  const file = path.join(__dirname, "../src/views/partials/event-subject.ejs");
  for (const source of ["ransomware", "telegram", "hibp"]) {
    const html = await ejs.renderFile(file, {
      ...helpers,
      e: { kind: "leak_mention", payload: { source, matchedTerms: ["acmepay"] } },
    });
    assert.ok(html.includes(leakSourceLabel(source)), source);
  }
});
