require("./helpers/env");
const { test, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const { env, schema } = require("../src/config");
const auth = require("../src/services/auth");

const PW = "correct horse battery";
const base = {
  MONGODB_URI: "mongodb://x/y",
  BASE_URL: "http://localhost:3000",
  SESSION_PASSWORD: "x".repeat(32),
};

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});
afterEach(() => {
  env.SIGNUP_ALLOWED = [];
});

test("SIGNUP_ALLOWED parses to lowercase entries; unset means open", () => {
  assert.deepEqual(
    schema.parse({ ...base, SIGNUP_ALLOWED: " Me@Example.com, @Acme.com ,," }).SIGNUP_ALLOWED,
    ["me@example.com", "@acme.com"]
  );
  assert.deepEqual(schema.parse(base).SIGNUP_ALLOWED, []);
});

test("signupAllowed matches exact addresses and whole @domains only", () => {
  const list = ["me@example.com", "@acme.com"];
  assert.equal(auth.signupAllowed("ME@example.com", list), true);
  assert.equal(auth.signupAllowed("anyone@acme.com", list), true);
  assert.equal(auth.signupAllowed("x@evilacme.com", list), false);
  assert.equal(auth.signupAllowed("x@sub.acme.com", list), false);
  assert.equal(auth.signupAllowed("other@example.com", list), false);
  assert.equal(auth.signupAllowed("other@example.com", []), true, "empty list is open sign-up");
});

test("sign-up refuses an address outside the allowlist and creates nothing", async (t) => {
  const { User } = await withDb(t);
  const { post, fetchWithCookies } = await startApp(t);
  env.SIGNUP_ALLOWED = ["me@example.com"];
  const res = await post("/signup", { email: "stranger@example.com", password: PW });
  assert.equal(res.status, 403);
  assert.match(await res.text(), /Sign-up is limited to invited addresses/);
  assert.equal(await User.countDocuments(), 0);
  assert.equal(mailer.outbox.length, 0);
  assert.equal(fetchWithCookies.jar.has("tw_session"), false);

  const ok = await post("/signup", { email: "me@example.com", password: PW });
  assert.equal(ok.status, 302);
  assert.equal(ok.headers.get("location"), "/domains");
});

test("createAccount makes a verified account whose password is set through a one-time link", async (t) => {
  const { User } = await withDb(t);
  const { link } = await auth.createAccount(" Me@Example.com ");
  const user = await User.findOne({ email: "me@example.com" });
  assert.ok(user.emailVerifiedAt, "verified: the operator vouches for the address");
  assert.match(link, /^http:\/\/localhost:3000\/reset\/[\w-]{20,}$/);
  assert.equal(
    await auth.login({ email: "me@example.com", password: PW }),
    null,
    "no usable password yet"
  );

  const token = link.split("/reset/")[1];
  assert.equal(await auth.completeReset({ token, password: PW }), true);
  assert.ok(await auth.login({ email: "me@example.com", password: PW }));
  assert.equal(await auth.completeReset({ token, password: PW }), false, "single use");

  await assert.rejects(auth.createAccount("me@example.com"), /already exists/);
});
