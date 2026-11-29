require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { BANNED } = require("../src/services/compliance/frameworks");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

/** A signed-in user A with one lookalike today, and user B with one of their own. */
async function setup(t) {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "a@example.com", password: PW });
  const a = await m.User.findOne({ email: "a@example.com" });
  await m.User.updateOne({ _id: a._id }, { company: "Acme Inc." });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const da = await m.Domain.create({ userId: a._id, name: "acme.com" });
  const db = await m.Domain.create({ userId: b._id, name: "bee.com" });
  const sa = await m.Sighting.create({
    userId: a._id,
    domainId: da._id,
    lookalike: "acme-login.com",
    severity: "critical",
  });
  await m.Sighting.create({ userId: b._id, domainId: db._id, lookalike: "bee-secret.com" });
  await m.Event.create({
    userId: a._id,
    domainId: da._id,
    sightingId: sa._id,
    kind: "page_mimics_login",
    severity: "critical",
    payload: { lookalike: "acme-login.com" },
  });
  return { m, app };
}

test("signed out, the page and the files send you to sign in", async (t) => {
  await withDb(t);
  const app = await startApp(t);
  for (const p of ["/compliance", "/compliance/pci.csv", "/compliance/summary.pdf"]) {
    const res = await app.fetchWithCookies(p, { headers: { accept: "text/html" } });
    assert.equal(res.status, 302, p);
    assert.match(res.headers.get("location"), /^\/login\?next=/);
  }
});

test("the page offers the four CSV files and the PDF, and never says compliant", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies("/compliance");
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const p of ["pci.csv", "iso.csv", "nis2.csv", "law25.csv", "summary.pdf"]) {
    assert.match(html, new RegExp(`formaction="/compliance/${p.replace(".", "\\.")}"`), p);
  }
  assert.match(html, /supports evidence for/i);
  assert.match(html, /<option value="fr"/);
  assert.doesNotMatch(html, BANNED);
  assert.match(html, /href="\/compliance"[^>]*aria-current="page"/, "nav entry is active");
});

test("a CSV downloads as an attachment with only the user's own rows", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies("/compliance/pci.csv?lang=en");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "text/csv; charset=utf-8");
  assert.match(
    res.headers.get("content-disposition"),
    /^attachment; filename="pci-dss-5\.4\.1_\d{4}-\d{2}-\d{2}_\d{4}-\d{2}-\d{2}_en\.csv"$/
  );
  assert.equal(res.headers.get("cache-control"), "no-store");
  const body = await res.text();
  assert.match(body, /acme-login\.com/);
  assert.doesNotMatch(body, /bee-secret/);
});

test("French CSVs use semicolons and French headers", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies("/compliance/nis2.csv?lang=fr");
  assert.equal(res.status, 200);
  const body = await res.text();
  const header = body.replace(/^\uFEFF/, "").split("\r\n")[0];
  assert.match(header, /^Référence;Énoncé;Événement;/);
  assert.match(body, /Copie de la page de connexion en ligne/);
});

test("the PDF downloads in either language", async (t) => {
  const { app } = await setup(t);
  for (const lang of ["en", "fr"]) {
    const res = await app.fetchWithCookies(`/compliance/summary.pdf?lang=${lang}`);
    assert.equal(res.status, 200, lang);
    assert.equal(res.headers.get("content-type"), "application/pdf");
    assert.match(res.headers.get("content-disposition"), new RegExp(`_${lang}\\.pdf"$`));
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf.subarray(0, 5).toString(), "%PDF-");
  }
});

test("unknown files are 404; bad languages and periods are 400", async (t) => {
  const { app } = await setup(t);
  assert.equal((await app.fetchWithCookies("/compliance/soc2.csv")).status, 404);
  assert.equal((await app.fetchWithCookies("/compliance/pci.csv?lang=de")).status, 400);
  assert.equal((await app.fetchWithCookies("/compliance/pci.csv?from=2026-13-01")).status, 400);
  const reversed = await app.fetchWithCookies("/compliance/pci.csv?from=2026-11-01&to=2026-10-01");
  assert.equal(reversed.status, 400);
  assert.match(await reversed.text(), /period/i);
});

test("a period with nothing in it still gives a CSV with its header row", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies("/compliance/law25.csv?from=2020-01-01&to=2020-01-31");
  assert.equal(res.status, 200);
  const lines = (await res.text()).split("\r\n").filter(Boolean);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /2 Circumstances of the incident/);
});
