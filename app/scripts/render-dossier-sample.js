// Render sample dossiers to PDF without a database, to check layout and fonts:
//   node app/scripts/render-dossier-sample.js <out-dir>
// then run `pdffonts` on each file. Uses made-up data for acme-corp.com.
require("../tests/helpers/env");
const fs = require("node:fs");
const path = require("node:path");
const { buildDossier } = require("../src/services/dossier/build");
const { renderDossierPdf } = require("../src/services/dossier/pdf");

const out = process.argv[2];
if (!out) {
  console.error("usage: node app/scripts/render-dossier-sample.js <out-dir>");
  process.exit(2);
}
fs.mkdirSync(out, { recursive: true });

const reg = new Date("2026-11-01T10:00:00Z");
const domain = { name: "acme-corp.com", target: 3, terms: ["acme bank"] };
const sighting = (lookalike) => ({
  _id: "65a1b2c3d4e5f60718293a4b",
  lookalike,
  severity: "critical",
  similarity: 0.92,
  punycode: lookalike.startsWith("xn--"),
  substring: lookalike.includes("acme-corp"),
  firstSeenAt: new Date("2026-11-02T00:00:00Z"),
  dns: { resolves: true, a: ["203.0.113.7"], mx: ["mx1.example.net"], ns: ["ns1.example.net"] },
  rdap: { registeredAt: reg, registrar: "Example Registrar, Inc." },
  cert: { firstIssuedAt: new Date("2026-11-03T00:00:00Z"), issuer: "Example CA" },
  http: {
    status: 200,
    title: "Acme Corp | Sign in to your account",
    hasPasswordForm: true,
    brandTermFound: true,
    similarity: 0.81,
    fetchedAt: new Date("2026-11-04T00:00:00Z"),
  },
});
const events = [
  { kind: "new_lookalike", severity: "low", at: new Date("2026-11-02T00:00:00Z") },
  { kind: "cert_issued", severity: "high", at: new Date("2026-11-03T00:00:00Z") },
  { kind: "page_mimics_login", severity: "critical", at: new Date("2026-11-04T00:00:00Z") },
];
const mentions = [
  { excerpt: "panel for acme-corp-login.shop", firstSeenAt: new Date("2026-11-05T00:00:00Z") },
];

(async () => {
  for (const [name, lang] of [
    ["xn--acm-corp-d1a.com", "en"],
    ["acme-corp.ca", "fr"],
    ["acme-corp-login.shop", "en"],
    ["acme-corp-login.shop", "fr"],
  ]) {
    const d = buildDossier({
      domain,
      sighting: sighting(name),
      events,
      mentions,
      lang,
      now: new Date("2026-11-29T15:00:00Z"),
    });
    const { buffer, pages, stamped } = await renderDossierPdf(d);
    const file = path.join(out, `dossier-${name}-${lang}.pdf`);
    fs.writeFileSync(file, buffer);
    console.log(`${file}: ${pages} pages, notice stamped on ${stamped}`);
  }
})();
