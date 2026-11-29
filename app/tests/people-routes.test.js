require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const WatchedPerson = require("../src/models/watchedPerson");
const PersonMatch = require("../src/models/personMatch");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

const valid = {
  firstName: "Nadia",
  lastName: "Haddad-Lévesque",
  otherNames: "Nadia Haddad",
  consentGivenBy: "Nadia Haddad-Lévesque",
  consentGivenAt: "2026-11-20",
  scope: "leak",
  consentReference: "HR file 114",
  noticeRead: "on",
};

async function signedIn(t, email = "p@example.com") {
  const models = await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  const user = await models.User.findOne({ email });
  return { ...models, ...app, user };
}

/** Form body with a repeated key, as a browser sends ticked checkboxes. */
function postMulti(app, path, pairs) {
  return app.fetchWithCookies(path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&"),
  });
}

test("the People page needs sign-in", async (t) => {
  const { base } = await signedIn(t);
  const anon = await fetch(`${base}/settings/people`, { redirect: "manual" });
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /^\/login/);
});

test("the People page shows the notice in English and French and the consent form", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const res = await fetchWithCookies("/settings/people");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /<section[^>]*lang="en"/);
  assert.match(html, /<section[^>]*lang="fr"/);
  assert.match(html, /180 days/);
  assert.match(html, /180 jours/);
  assert.match(html, /outside Quebec/);
  assert.match(html, /à l'extérieur du Québec/);
  for (const f of [
    "firstName",
    "lastName",
    "otherNames",
    "consentGivenBy",
    "consentGivenAt",
    "consentReference",
    "noticeRead",
    "common",
  ])
    assert.match(html, new RegExp(`name="${f}"`), f);
  for (const s of ["registration", "lookalike", "certificate", "leak"])
    assert.match(html, new RegExp(`name="scope" value="${s}">`), `${s} starts unticked`);
  assert.match(html, /href="\/settings\/people"[^>]*aria-current="page"/);
  assert.doesNotMatch(html, /[–—]/, "no en or em dashes");
});

test("adding a person with consent stores it and never puts the name in the URL", async (t) => {
  const app = await signedIn(t);
  const res = await postMulti(app, "/settings/people", [
    ...Object.entries(valid).filter(([k]) => k !== "scope"),
    ["scope", "leak"],
    ["scope", "certificate"],
  ]);
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/people?added=1");
  const p = await WatchedPerson.findOne({ userId: app.user._id }).lean();
  assert.deepEqual(p.consent.scope.sort(), ["certificate", "leak"]);
  const html = await (await app.fetchWithCookies("/settings/people?added=1")).text();
  assert.match(html, /Nadia Haddad-Lévesque/);
  assert.doesNotMatch(html, /common name<\/span>/);
  assert.match(html, /2026-11-20/);
  assert.match(html, /HR file 114/);
});

test("a form without consent is refused, kept, and stores nothing", async (t) => {
  const app = await signedIn(t);
  const res = await app.post("/settings/people", { ...valid, noticeRead: "" });
  assert.equal(res.status, 400);
  const html = await res.text();
  assert.match(html, /privacy notice/i);
  assert.match(html, /value="Haddad-Lévesque"/);
  assert.equal(await WatchedPerson.countDocuments(), 0);
});

test("removing a person deletes them and their matches; other accounts cannot", async (t) => {
  const app = await signedIn(t);
  await app.post("/settings/people", valid);
  const p = await WatchedPerson.findOne().lean();
  const at = new Date();
  await PersonMatch.create({
    userId: app.user._id,
    personId: p._id,
    source: "leak",
    ref: "darkweb:http://x.onion/1",
    variant: "full",
    excerpt: "Nadia Haddad-Lévesque acme",
    severity: "high",
    firstSeenAt: at,
    lastSeenAt: at,
    expiresAt: new Date(at.getTime() + 86400_000),
  });
  const page = await (await app.fetchWithCookies("/settings/people")).text();
  assert.match(page, /darkweb:http:\/\/x\.onion\/1/);

  const other = await startApp(t);
  await other.post("/signup", { email: "q@example.com", password: PW });
  const denied = await other.post(`/settings/people/${p._id}/delete`, {});
  assert.equal(denied.status, 404);
  assert.equal(await WatchedPerson.countDocuments(), 1);

  const res = await app.post(`/settings/people/${p._id}/delete`, {});
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/people?removed=1");
  assert.equal(await WatchedPerson.countDocuments(), 0);
  assert.equal(await PersonMatch.countDocuments(), 0);
});

test("a match can be dismissed", async (t) => {
  const app = await signedIn(t);
  await app.post("/settings/people", valid);
  const p = await WatchedPerson.findOne().lean();
  const at = new Date();
  const m = await PersonMatch.create({
    userId: app.user._id,
    personId: p._id,
    source: "leak",
    ref: "darkweb:x",
    variant: "full",
    firstSeenAt: at,
    lastSeenAt: at,
    expiresAt: new Date(at.getTime() + 86400_000),
  });
  const res = await app.post(`/settings/people/matches/${m._id}/dismiss`, {});
  assert.equal(res.status, 302);
  assert.equal((await PersonMatch.findById(m._id)).state, "dismissed");
});

test("the printable notice has both languages and the notice version", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const html = await (await fetchWithCookies("/settings/people/notice")).text();
  assert.match(html, /lang="en"/);
  assert.match(html, /lang="fr"/);
  assert.match(html, /2026-11-29/);
});

test("deleting the account removes watched people and their matches", async (t) => {
  const app = await signedIn(t);
  await app.post("/settings/people", valid);
  const p = await WatchedPerson.findOne().lean();
  const at = new Date();
  await PersonMatch.create({
    userId: app.user._id,
    personId: p._id,
    source: "leak",
    ref: "darkweb:x",
    variant: "full",
    firstSeenAt: at,
    lastSeenAt: at,
    expiresAt: new Date(at.getTime() + 86400_000),
  });
  const res = await app.post("/settings/account/delete", {
    typedEmail: "p@example.com",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.equal(await WatchedPerson.countDocuments(), 0);
  assert.equal(await PersonMatch.countDocuments(), 0);
});

test("the settings sub-nav links to People", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const html = await (await fetchWithCookies("/settings/profile")).text();
  assert.match(html, /href="\/settings\/people"/);
});

test("a frequent name shows the common-name chip without the box ticked", async (t) => {
  const app = await signedIn(t);
  await app.post("/settings/people", { ...valid, firstName: "Jean", lastName: "Tremblay" });
  const html = await (await app.fetchWithCookies("/settings/people")).text();
  assert.match(html, /common name<\/span>/);
});
