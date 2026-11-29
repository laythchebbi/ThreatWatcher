require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

/** A signed-in user with one domain and four sightings in different states. */
async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "b@example.com", password: PW });
  const user = await models.User.findOne({ email: "b@example.com" });
  await models.User.updateOne({ _id: user._id }, { company: "Acme Corp" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const mk = (lookalike, extra) =>
    models.Sighting.create({ userId: user._id, domainId: domain._id, lookalike, ...extra });
  const s = {
    high: await mk("acme-c0rp.com", { severity: "high", dns: { mx: ["mx.example"] } }),
    critical: await mk("acmecorp.com", { severity: "critical" }),
    medium: await mk("acme-corp.co", { severity: "medium" }),
    dismissed: await mk("acme-corp.net", { severity: "critical", state: "dismissed" }),
  };
  return { ...models, ...app, user, domain, s };
}

test("briefings need a signed-in user", async (t) => {
  const { base } = await setup(t);
  const res = await fetch(`${base}/briefings`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=%2Fbriefings/);
});

test("the list shows open high and critical lookalikes; all=1 adds the rest of the open ones", async (t) => {
  const { fetchWithCookies, s } = await setup(t);
  const html = await (await fetchWithCookies("/briefings")).text();
  assert.match(html, /acme-c0rp\.com/);
  assert.match(html, /acmecorp\.com/);
  assert.doesNotMatch(html, /acme-corp\.co\b(?!m)/);
  assert.doesNotMatch(html, /acme-corp\.net/);
  assert.ok(html.indexOf("acmecorp.com") < html.indexOf("acme-c0rp.com"), "worst first");
  assert.ok(html.includes(`/briefings/${s.high._id}?lang=fr`));
  assert.ok(html.includes(`/briefings/${s.high._id}/pdf?lang=both`));
  assert.match(html, /href="\/briefings"[^>]*aria-current="page"/);
  const all = await (await fetchWithCookies("/briefings?all=1")).text();
  assert.match(all, /acme-corp\.co\b(?!m)/);
  assert.doesNotMatch(all, /acme-corp\.net/);
});

test("the card is a standalone light page with the change marked", async (t) => {
  const { fetchWithCookies, s } = await setup(t);
  const res = await fetchWithCookies(`/briefings/${s.high._id}`);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /<html lang="en">/);
  assert.match(html, /\/static\/css\/briefing\.css/);
  assert.doesNotMatch(html, /\/static\/css\/styles\.css/);
  assert.doesNotMatch(html, /tw-sidebar/);
  assert.match(html, /<mark[^>]*>0<\/mark>/);
  assert.match(html, /Acme Corp staff briefing/);
  assert.match(html, /can receive email/);
  assert.match(html, /your IT or security team/);
  assert.doesNotMatch(html, /<img/);
  assert.ok(html.includes(`/briefings/${s.high._id}/pdf?lang=en`));
});

test("French and both-language cards", async (t) => {
  const { fetchWithCookies, s } = await setup(t);
  const fr = await (await fetchWithCookies(`/briefings/${s.critical._id}?lang=fr`)).text();
  assert.match(fr, /<html lang="fr-CA">/);
  assert.match(fr, /Attention à cette fausse adresse/);
  assert.match(fr, /class="gap"/);
  const both = await (await fetchWithCookies(`/briefings/${s.critical._id}?lang=both`)).text();
  assert.match(both, /<article class="card" lang="en">/);
  assert.match(both, /<article class="card" lang="fr-CA">/);
  const odd = await fetchWithCookies(`/briefings/${s.critical._id}?lang=de`);
  assert.equal(odd.status, 200);
  assert.match(await odd.text(), /<html lang="en">/);
});

test("someone else's, dismissed or unknown sightings are not found", async (t) => {
  const { fetchWithCookies, s, Sighting, Domain, User } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const od = await Domain.create({ userId: other._id, name: "other.com" });
  const os = await Sighting.create({ userId: other._id, domainId: od._id, lookalike: "0ther.com" });
  for (const path of [
    `/briefings/${os._id}`,
    `/briefings/${os._id}/pdf`,
    `/briefings/${s.dismissed._id}`,
    `/briefings/000000000000000000000000`,
    `/briefings/not-an-id`,
  ]) {
    const res = await fetchWithCookies(path);
    assert.equal(res.status, 404, path);
  }
});

test("the PDF downloads with a named file", async (t) => {
  const { fetchWithCookies, s } = await setup(t);
  const res = await fetchWithCookies(`/briefings/${s.high._id}/pdf?lang=fr`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "application/pdf");
  assert.equal(
    res.headers.get("content-disposition"),
    'attachment; filename="staff-briefing-acme-c0rp.com-fr.pdf"'
  );
  const buf = Buffer.from(await res.arrayBuffer());
  assert.equal(buf.subarray(0, 5).toString(), "%PDF-");
  const both = await fetchWithCookies(`/briefings/${s.high._id}/pdf?lang=both`);
  assert.match(both.headers.get("content-disposition"), /-en-fr\.pdf"$/);
});

test("the report-to contact is saved, shown on cards, and can be cleared", async (t) => {
  const { fetchWithCookies, post, User, s } = await setup(t);
  const res = await post("/briefings/report-to", { reportTo: "  security@acme-corp.com " });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/briefings?saved=1");
  assert.equal(
    (await User.findOne({ email: "b@example.com" })).briefingReportTo,
    "security@acme-corp.com"
  );
  const list = await (await fetchWithCookies("/briefings?saved=1")).text();
  assert.match(list, /value="security@acme-corp\.com"/);
  const card = await (await fetchWithCookies(`/briefings/${s.high._id}`)).text();
  assert.match(card, /Report any message from it to security@acme-corp\.com/);

  const long = await post("/briefings/report-to", { reportTo: "x".repeat(121) });
  assert.equal(long.status, 400);
  assert.match(await long.text(), /120 characters/);
  assert.equal(
    (await User.findOne({ email: "b@example.com" })).briefingReportTo,
    "security@acme-corp.com"
  );

  await post("/briefings/report-to", { reportTo: "" });
  assert.equal((await User.findOne({ email: "b@example.com" })).briefingReportTo, undefined);
});

test("markup in the contact or company is escaped on the card", async (t) => {
  const { fetchWithCookies, post, User, s } = await setup(t);
  await post("/briefings/report-to", { reportTo: "<script>alert(1)</script>" });
  await User.updateOne({ email: "b@example.com" }, { company: "<b>Acme</b>" });
  const card = await (await fetchWithCookies(`/briefings/${s.high._id}`)).text();
  assert.doesNotMatch(card, /<script>alert/);
  assert.doesNotMatch(card, /<b>Acme/);
  assert.match(card, /&lt;script&gt;/);
});

test("every font the card stylesheet names is a vendored woff2 the app serves", async (t) => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { base } = await startApp(t);
  const css = fs.readFileSync(path.join(__dirname, "../src/public/css/briefing.css"), "utf8");
  const urls = [...css.matchAll(/url\("(\/static\/fonts\/[^"]+\.woff2)"\)/g)].map((m) => m[1]);
  assert.equal(urls.length, 6);
  for (const u of urls) {
    const res = await fetch(base + u);
    assert.equal(res.status, 200, u);
    assert.match(res.headers.get("content-type") || "", /font\/woff2/, u);
  }
  const page = await fetch(`${base}/static/css/briefing.css`);
  assert.equal(page.status, 200);
});
