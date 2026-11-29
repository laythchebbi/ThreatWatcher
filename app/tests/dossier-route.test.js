require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };
const html = { headers: { accept: "text/html" } };
const BANNED =
  /\b(FBI|CIA|NSA|Bureau|Agency|Federal|Department of|TOP SECRET|CLASSIFIED|NOFORN|seal of)\b|SECRET\/\//i;
const DASHES = /[–—]|&mdash;|&ndash;/;

let pdftotext = true;
try {
  execFileSync("pdftotext", ["-v"], { stdio: "ignore" });
} catch {
  pdftotext = false;
}

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "d@example.com", password: PW });
  await models.User.updateOne({ email: "d@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "d@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    target: 3,
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  const mk = (over) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      severity: "critical",
      similarity: 0.92,
      dns: { resolves: true, a: ["203.0.113.7"], mx: ["mx.example.net"], ns: [] },
      rdap: { registeredAt: new Date("2026-11-01T00:00:00Z"), registrar: "Example Registrar" },
      cert: { firstIssuedAt: new Date("2026-11-02T00:00:00Z"), issuer: "Example CA" },
      http: { status: 200, title: "Acme sign in", hasPasswordForm: true, brandTermFound: true },
      ...over,
    });
  const com = await mk({ lookalike: "acme-c0rp.com" });
  const ca = await mk({ lookalike: "acme-corp.ca" });
  const shop = await mk({ lookalike: "acme-corp.shop" });
  const dismissed = await mk({ lookalike: "acme-corp.net", state: "dismissed" });
  await models.Event.create({
    userId: user._id,
    domainId: domain._id,
    sightingId: com._id,
    kind: "page_mimics_login",
    severity: "critical",
    at: new Date("2026-11-03T00:00:00Z"),
  });
  const url = (s, suffix = "") => `/domains/${domain._id}/sightings/${s._id}/dossier${suffix}`;
  return { ...models, ...app, user, domain, com, ca, shop, dismissed, url };
}

test("the English page maps evidence to three elements, names UDRP, and says not legal advice", async (t) => {
  const { fetchWithCookies, url, com } = await setup(t);
  const res = await fetchWithCookies(url(com), html);
  assert.equal(res.status, 200);
  const body = await res.text();
  assert.equal(body.match(/Not legal advice/g).length >= 2, true, "top and bottom of the page");
  assert.match(body, /data-element="similar"/);
  assert.match(body, /data-element="no_interest"/);
  assert.match(body, /data-element="bad_faith"/);
  assert.match(body, /data-policy="udrp"/);
  assert.doesNotMatch(body, /data-policy="urs"/, ".com has no URS");
  assert.match(body, /WIPO/);
  assert.match(body, /data-code="login_clone"/);
  assert.match(body, /TARGET 03/);
  assert.doesNotMatch(body, DASHES);
  assert.doesNotMatch(body, BANNED);
});

test("the French page carries the French notice and lang", async (t) => {
  const { fetchWithCookies, url, com } = await setup(t);
  const body = await (await fetchWithCookies(url(com, "?lang=fr"), html)).text();
  assert.match(body, /lang="fr-CA"/);
  assert.ok(body.match(/Ceci n’est pas un avis juridique/g).length >= 2);
  assert.match(body, /mauvaise foi/);
  assert.doesNotMatch(body, DASHES);
  assert.doesNotMatch(body, BANNED);
});

test(".ca names the CIRA CDRP; a new gTLD adds URS", async (t) => {
  const { fetchWithCookies, url, ca, shop } = await setup(t);
  const caBody = await (await fetchWithCookies(url(ca), html)).text();
  assert.match(caBody, /data-policy="cdrp"/);
  assert.doesNotMatch(caBody, /data-policy="udrp"/);
  assert.match(caBody, /Canadian Presence/);
  const shopBody = await (await fetchWithCookies(url(shop), html)).text();
  assert.match(shopBody, /data-policy="urs"/);
  assert.match(shopBody, /data-policy="udrp"/);
});

test("another user's domain is 404; a dismissed lookalike gets no dossier", async (t) => {
  const { fetchWithCookies, Domain, User, url, com, dismissed } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  const r = await fetchWithCookies(`/domains/${theirs._id}/sightings/${com._id}/dossier`, json);
  assert.equal(r.status, 404);
  assert.equal((await fetchWithCookies(url(dismissed), json)).status, 409);
  assert.equal((await fetchWithCookies(url(dismissed, ".pdf"), json)).status, 409);
});

test("signed out, the dossier redirects to sign-in", async (t) => {
  const { base, url, com } = await setup(t);
  const res = await fetch(base + url(com), { redirect: "manual" });
  assert.equal(res.status, 302);
});

for (const lang of ["en", "fr"]) {
  test(`the ${lang} PDF downloads, names no generator, and says not legal advice on every page`, async (t) => {
    const { fetchWithCookies, url, com } = await setup(t);
    const res = await fetchWithCookies(url(com, `.pdf?lang=${lang}`));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "application/pdf");
    assert.match(
      res.headers.get("content-disposition"),
      new RegExp(`attachment; filename="dossier-acme-c0rp\\.com-${lang}\\.pdf"`)
    );
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf.subarray(0, 5).toString(), "%PDF-");
    assert.ok(!buf.includes("PDFKit"), "no generator name in the metadata");
    if (!pdftotext) return t.diagnostic("pdftotext not installed; page text not checked");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dossier-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const file = path.join(dir, "d.pdf");
    fs.writeFileSync(file, buf);
    const pages = execFileSync("pdftotext", ["-layout", file, "-"], { encoding: "utf8" })
      .split("\f")
      .filter((p) => p.trim());
    assert.ok(pages.length >= 2, "a multi-page dossier");
    const notice = lang === "fr" ? /Ceci n.est pas un avis juridique/i : /Not legal advice/i;
    pages.forEach((p, i) => assert.match(p, notice, `page ${i + 1}`));
    const all = pages.join("\n");
    assert.doesNotMatch(all, DASHES);
    assert.doesNotMatch(all, BANNED);
  });
}
