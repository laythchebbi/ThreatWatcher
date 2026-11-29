// Settings → Check page: owned lists, the public link, and the reports it collected.
require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const limiter = require("../src/services/check/limiter");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
  limiter._reset();
});

async function signedIn(t, { verified = true } = {}) {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "c@example.com", password: PW });
  const user = await m.User.findOneAndUpdate(
    { email: "c@example.com" },
    { emailVerifiedAt: verified ? new Date() : null, company: "Acme Corp" },
    { new: true }
  );
  return { m, app, user };
}

const SAVE = {
  enabled: "on",
  displayName: "Acme",
  ownedDomains: "acme.com\r\nACME.ca.\r\n\r\n",
  ownedPhones: "+1 514 555 0100",
  impostorPhones: "",
};

test("the check page settings need a signed-in user", async (t) => {
  const { app } = await signedIn(t);
  const anon = await fetch(`${app.base}/settings/check`, { redirect: "manual" });
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /^\/login\?next=/);
});

test("first visit makes a switched-off page prefilled from watched domains", async (t) => {
  const { m, app, user } = await signedIn(t);
  await m.Domain.create({ userId: user._id, name: "acme.com" });
  await m.Domain.create({ userId: user._id, name: "acme-shop.com" });
  const html = await (await app.fetchWithCookies("/settings/check")).text();
  const page = await m.CheckPage.findOne({ userId: user._id });
  assert.ok(page);
  assert.match(page.slug, /^[a-z2-7]{12}$/);
  assert.equal(page.enabled, false);
  assert.deepEqual(page.ownedDomains, []);
  assert.match(html, /acme-shop\.com/);
  assert.match(html, /value="Acme Corp"/);
  assert.match(html, /href="\/settings\/check"[^>]*aria-current="page"/);
  // switched off: the public link answers 404
  assert.equal((await app.fetchWithCookies(`/check/${page.slug}`)).status, 404);
});

test("saving stores normalised lists and switches the public page on", async (t) => {
  const { m, app, user } = await signedIn(t);
  await app.fetchWithCookies("/settings/check");
  const res = await app.post("/settings/check", SAVE);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/check?saved=1");
  const page = await m.CheckPage.findOne({ userId: user._id });
  assert.equal(page.enabled, true);
  assert.equal(page.saved, true);
  assert.deepEqual(page.ownedDomains, ["acme.com", "acme.ca"]);
  assert.deepEqual(page.ownedPhones, ["+1 514 555 0100"]);
  const pub = await app.fetchWithCookies(`/check/${page.slug}`);
  assert.equal(pub.status, 200);
  assert.match(await pub.text(), /Is this really Acme\?/);
  const again = await (await app.fetchWithCookies("/settings/check?saved=1")).text();
  assert.match(again, /Saved\./);
  assert.ok(again.includes(`/check/${page.slug}`));
});

test("bad lines are refused with the line named", async (t) => {
  const { m, app, user } = await signedIn(t);
  const badDomain = await app.post("/settings/check", {
    ...SAVE,
    ownedDomains: "acme.com\nnot a domain",
  });
  assert.equal(badDomain.status, 400);
  assert.match(
    await badDomain.text(),
    /&#34;not a domain&#34; is not a domain name|"not a domain" is not a domain name/
  );
  const badPhone = await app.post("/settings/check", { ...SAVE, impostorPhones: "555" });
  assert.equal(badPhone.status, 400);
  assert.match(await badPhone.text(), /is not a phone number/);
  const many = Array.from({ length: 101 }, (_, i) => `d${i}.com`).join("\n");
  const tooMany = await app.post("/settings/check", { ...SAVE, ownedDomains: many });
  assert.equal(tooMany.status, 400);
  assert.match(await tooMany.text(), /at most 100/);
  const page = await m.CheckPage.findOne({ userId: user._id });
  assert.ok(!page || !page.enabled);
});

test("switching on needs a display name and a verified email", async (t) => {
  const { m, app, user } = await signedIn(t, { verified: false });
  const unverified = await app.post("/settings/check", SAVE);
  assert.equal(unverified.status, 400);
  assert.match(await unverified.text(), /Verify your email/);
  await m.User.updateOne({ _id: user._id }, { emailVerifiedAt: new Date() });
  const noName = await app.post("/settings/check", { ...SAVE, displayName: " " });
  assert.equal(noName.status, 400);
  assert.match(await noName.text(), /Give the page a name/);
  // switched off, an unnamed page saves fine
  const off = await app.post("/settings/check", { ...SAVE, enabled: "", displayName: "" });
  assert.equal(off.status, 302);
});

test("a new link retires the old one", async (t) => {
  const { m, app, user } = await signedIn(t);
  await app.post("/settings/check", SAVE);
  const before = (await m.CheckPage.findOne({ userId: user._id })).slug;
  const res = await app.post("/settings/check/new-link", {});
  assert.equal(res.status, 302);
  const after = (await m.CheckPage.findOne({ userId: user._id })).slug;
  assert.notEqual(after, before);
  assert.equal((await app.fetchWithCookies(`/check/${before}`)).status, 404);
  assert.equal((await app.fetchWithCookies(`/check/${after}`)).status, 200);
});

test("the latest reports are listed, escaped and never linked", async (t) => {
  const { m, app, user } = await signedIn(t);
  await app.post("/settings/check", SAVE);
  const other = await m.User.create({ email: "o@example.com", passwordHash: "x" });
  const row = (userId, value, extra = {}) =>
    m.PhishReport.create({
      userId,
      source: "check_page",
      kind: "url",
      value,
      subject: "evil.net",
      verdict: "unknown",
      ...extra,
    });
  await row(user._id, "https://evil.net/<img src=x onerror=alert(1)>", { note: "<b>hi</b>" });
  await row(other._id, "https://not-mine.example/");
  const html = await (await app.fetchWithCookies("/settings/check")).text();
  assert.match(html, /evil\.net\/&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&lt;b&gt;hi&lt;\/b&gt;/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.doesNotMatch(html, /href="https:\/\/evil\.net/);
  assert.doesNotMatch(html, /not-mine/);
});

test("deleting the account removes its check page and reports", async (t) => {
  const { m, app, user } = await signedIn(t);
  await app.post("/settings/check", SAVE);
  await m.PhishReport.create({
    userId: user._id,
    source: "check_page",
    kind: "url",
    value: "x.net",
    subject: "x.net",
    verdict: "unknown",
  });
  const res = await app.post("/settings/account/delete", {
    typedEmail: "c@example.com",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.equal(await m.CheckPage.countDocuments({ userId: user._id }), 0);
  assert.equal(await m.PhishReport.countDocuments({ userId: user._id }), 0);
});
