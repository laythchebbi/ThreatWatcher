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

async function signedIn(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  return { ...models, ...app };
}

test("settings needs a signed-in user and opens on the profile", async (t) => {
  const { base } = await signedIn(t);
  const anon = await fetch(`${base}/settings/profile`, { redirect: "manual" });
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /^\/login\?next=/);
});

test("profile page shows the four fields, the sub-nav, and real sidebar links", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const root = await fetchWithCookies("/settings");
  assert.equal(root.status, 302);
  assert.equal(root.headers.get("location"), "/settings/profile");
  const html = await (await fetchWithCookies("/settings/profile")).text();
  for (const f of ["name", "company", "jobTitle", "timezone"])
    assert.match(html, new RegExp(`name="${f}"`));
  for (const s of ["/settings/sign-in", "/settings/connectors", "/settings/account"])
    assert.ok(html.includes(s), s);
  assert.match(html, /href="\/settings\/profile"/);
  assert.doesNotMatch(html, /Soon/);
});

test("valid profile values are saved", async (t) => {
  const { post, User } = await signedIn(t);
  const res = await post("/settings/profile", {
    name: "  Nadia Haddad ",
    company: "Acme Corp",
    jobTitle: "IT lead",
    timezone: "Europe/Paris",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/profile?saved=1");
  const u = await User.findOne({ email: "p@example.com" });
  assert.equal(u.name, "Nadia Haddad");
  assert.equal(u.company, "Acme Corp");
  assert.equal(u.jobTitle, "IT lead");
  assert.equal(u.timezone, "Europe/Paris");
});

test("an unknown time zone or an 81-character field is refused and nothing changes", async (t) => {
  const { post, User } = await signedIn(t);
  const tz = await post("/settings/profile", { name: "A", timezone: "Mars/Olympus" });
  assert.equal(tz.status, 400);
  assert.match(await tz.text(), /Choose a time zone from the list\./);
  const long = await post("/settings/profile", { name: "x".repeat(81), timezone: "UTC" });
  assert.equal(long.status, 400);
  const u = await User.findOne({ email: "p@example.com" });
  assert.equal(u.name, undefined);
  assert.equal(u.timezone, "UTC");
});
