require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { lastCompletePeriod } = require("../src/services/reports/periods");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "rep@example.com", password: PW });
  const user = await models.User.findOne({ email: "rep@example.com" });
  return { ...models, ...app, user };
}

test("the reports page needs a signed-in user", async (t) => {
  const { base } = await signedIn(t);
  const res = await fetch(`${base}/settings/reports`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=/);
  const dl = await fetch(`${base}/settings/reports/download/2026-10/report.pdf`, {
    redirect: "manual",
  });
  assert.equal(dl.status, 302);
});

test("the page shows the three choices, the tab, and download links", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const res = await fetchWithCookies("/settings/reports");
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const f of ["cadence", "lang", "edition"]) assert.match(html, new RegExp(`name="${f}"`));
  assert.match(html, /href="\/settings\/reports" aria-current="page"/);
  const month = lastCompletePeriod("monthly", new Date(), "UTC").key;
  const quarter = lastCompletePeriod("quarterly", new Date(), "UTC").key;
  assert.ok(html.includes(`/settings/reports/download/${month}/report.pdf`));
  assert.ok(html.includes(`/settings/reports/download/${quarter}/summary.csv`));
  assert.match(html, /Off/);
});

test("turning reports on starts with the next period, not a back-fill", async (t) => {
  const { post, User, user } = await signedIn(t);
  const res = await post("/settings/reports", {
    cadence: "monthly",
    lang: "fr",
    edition: "shareable",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/reports?saved=1");
  let u = await User.findById(user._id);
  assert.equal(u.reports.cadence, "monthly");
  assert.equal(u.reports.lang, "fr");
  assert.equal(u.reports.edition, "shareable");
  const month = lastCompletePeriod("monthly", new Date(), "UTC").key;
  assert.equal(u.reports.lastPeriod, month);

  await User.updateOne({ _id: user._id }, { $set: { "reports.lastPeriod": "2020-01" } });
  await post("/settings/reports", { cadence: "monthly", lang: "en", edition: "full" });
  u = await User.findById(user._id);
  assert.equal(u.reports.lastPeriod, "2020-01", "same cadence keeps its place");

  await post("/settings/reports", { cadence: "quarterly", lang: "en", edition: "full" });
  u = await User.findById(user._id);
  assert.equal(u.reports.lastPeriod, lastCompletePeriod("quarterly", new Date(), "UTC").key);
});

test("unknown values are refused and nothing changes", async (t) => {
  const { post, User, user } = await signedIn(t);
  const res = await post("/settings/reports", { cadence: "weekly", lang: "en", edition: "full" });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Choose how often/);
  const bad = await post("/settings/reports", { cadence: "monthly", lang: "de", edition: "full" });
  assert.equal(bad.status, 400);
  assert.equal((await User.findById(user._id)).reports.cadence, "off");
});

test("downloads: PDF and CSV for a finished period, in the chosen edition", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const month = lastCompletePeriod("monthly", new Date(), "UTC").key;
  const pdf = await fetchWithCookies(`/settings/reports/download/${month}/report.pdf`);
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers.get("content-type"), "application/pdf");
  assert.equal(
    pdf.headers.get("content-disposition"),
    `attachment; filename="threat-watcher-${month}-en.pdf"`
  );
  assert.equal(pdf.headers.get("cache-control"), "no-store");
  assert.equal(
    Buffer.from(await pdf.arrayBuffer())
      .subarray(0, 5)
      .toString(),
    "%PDF-"
  );

  const csv = await fetchWithCookies(
    `/settings/reports/download/${month}/lookalikes.csv?edition=shareable&lang=fr`
  );
  assert.equal(csv.status, 200);
  assert.equal(csv.headers.get("content-type"), "text/csv; charset=utf-8");
  assert.match(csv.headers.get("content-disposition"), /fr-partageable-domaines-sosies\.csv"$/);
  assert.match(await csv.text(), /^\ufeff?domaine_surveille;/);
});

test("downloads refuse unknown files, malformed keys and unfinished periods", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const month = lastCompletePeriod("monthly", new Date(), "UTC").key;
  const next = new Date();
  const current = `${next.getUTCFullYear()}-${String(next.getUTCMonth() + 1).padStart(2, "0")}`;
  for (const path of [
    `/settings/reports/download/${month}/report.exe`,
    "/settings/reports/download/2026-13/report.pdf",
    `/settings/reports/download/${current}/report.pdf`,
    `/settings/reports/download/${month}/report.pdf?edition=secret`,
  ])
    assert.equal((await fetchWithCookies(path)).status, 404, path);
});
