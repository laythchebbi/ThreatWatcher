process.env.ADMIN_EMAILS = "Boss@Example.com";
require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { env, schema } = require("../src/config");
const { isAdmin } = require("../src/middleware/admin");

const PW = "correct horse battery";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

test("ADMIN_EMAILS is lower-cased and the new flags have their defaults", () => {
  assert.deepEqual(env.ADMIN_EMAILS, ["boss@example.com"]);
  const base = {
    MONGODB_URI: "mongodb://x/y",
    BASE_URL: "http://localhost:3000",
    SESSION_PASSWORD: "x".repeat(32),
  };
  assert.deepEqual(schema.parse(base).ADMIN_EMAILS, []);
  assert.equal(schema.parse(base).RANSOMLOOK_ENABLED, true);
  assert.equal(schema.parse(base).TOR_SOCKS_URL, undefined);
  assert.equal(schema.parse({ ...base, RANSOMLOOK_ENABLED: "false" }).RANSOMLOOK_ENABLED, false);
});

test("isAdmin needs a verified email that is listed, in any case", () => {
  const verified = new Date();
  assert.equal(isAdmin({ email: "boss@example.com" }), false, "unverified");
  assert.equal(isAdmin({ email: "other@example.com", emailVerifiedAt: verified }), false);
  assert.equal(isAdmin({ email: "BOSS@example.com", emailVerifiedAt: verified }), true);
  assert.equal(isAdmin(undefined), false);
});

async function signIn(t, email, verified) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  if (verified) await models.User.updateOne({ email }, { emailVerifiedAt: new Date() });
  return app;
}

test("/admin/sources is 404 for a signed-in non-admin and a login redirect when signed out", async (t) => {
  const app = await signIn(t, "w@example.com", true);
  const res = await app.fetchWithCookies("/admin/sources", { headers: { accept: "text/html" } });
  assert.equal(res.status, 404);
  const unknown = await app.fetchWithCookies("/nope-nothing", { headers: { accept: "text/html" } });
  assert.match(await res.text(), /Not found/);
  assert.equal(unknown.status, 404);
  app.fetchWithCookies.jar.clear();
  const out = await app.fetchWithCookies("/admin/sources", { headers: { accept: "text/html" } });
  assert.equal(out.status, 302);
  assert.match(out.headers.get("location"), /^\/login/);
});

test("the sidebar links to the admin pages for an admin only", async (t) => {
  const admin = await signIn(t, "boss@example.com", true);
  const html = await (await admin.fetchWithCookies("/dark-web")).text();
  assert.match(html, /href="\/admin\/sources"/);
  assert.match(html, /href="\/admin\/search"/);
});

test("a non-admin's sidebar has no admin link", async (t) => {
  const user = await signIn(t, "w@example.com", true);
  const html = await (await user.fetchWithCookies("/dark-web")).text();
  assert.doesNotMatch(html, /href="\/admin\/sources"/);
});

test("a signed-in admin passes requireAdmin", async (t) => {
  const admin = await signIn(t, "boss@example.com", true);
  const res = await admin.fetchWithCookies("/admin/sources", { headers: { accept: "text/html" } });
  assert.equal(res.status, 200);
});
