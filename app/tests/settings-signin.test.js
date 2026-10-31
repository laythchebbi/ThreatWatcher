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
  await app.post("/signup", { email: "old@example.com", password: PW });
  mailer._reset();
  return { ...models, ...app };
}
const mailTo = (addr) => mailer.outbox.filter((m) => m.to === addr);
const linkIn = (m) => m.text.match(/\/settings\/email\/confirm\/([A-Za-z0-9_-]+)/)[1];

test("a wrong current password stops an email change and sends nothing", async (t) => {
  const { post } = await signedIn(t);
  const res = await post("/settings/sign-in/email", {
    newEmail: "new@example.com",
    password: "wrong password!",
  });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Your current password is wrong\./);
  assert.equal(mailer.outbox.length, 0);
});

test("an email change applies only when the new address confirms it", async (t) => {
  const { post, fetchWithCookies, base, User } = await signedIn(t);
  const before = (await User.findOne({ email: "old@example.com" })).sessionVersion;
  const res = await post("/settings/sign-in/email", { newEmail: "New@Example.com", password: PW });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/sign-in?sent=1");
  assert.equal(mailTo("new@example.com").length, 1, "confirmation to the new address");
  assert.match(mailTo("old@example.com")[0].subject, /sign-in email is changing/);
  assert.ok(await User.findOne({ email: "old@example.com" }), "unchanged until confirmed");
  const token = linkIn(mailTo("new@example.com")[0]);
  const ok = await fetch(`${base}/settings/email/confirm/${token}`, { redirect: "manual" });
  assert.equal(ok.status, 200);
  assert.match(await ok.text(), /Your sign-in email is now new@example\.com/);
  const u = await User.findOne({ email: "new@example.com" });
  assert.ok(u);
  assert.equal(u.pendingEmail, undefined);
  assert.equal(u.sessionVersion, before + 1);
  const again = await fetch(`${base}/settings/email/confirm/${token}`, { redirect: "manual" });
  assert.match(await again.text(), /This link has expired or was already used\./);
  assert.equal((await fetchWithCookies("/")).status, 302, "this browser's old session is revoked");
});

test("an address taken by another account looks exactly like success", async (t) => {
  const { post, User } = await signedIn(t);
  await User.create({ email: "taken@example.com", passwordHash: "x" });
  const free = await post("/settings/sign-in/email", {
    newEmail: "free@example.com",
    password: PW,
  });
  rateLimit._reset();
  mailer._reset();
  const taken = await post("/settings/sign-in/email", {
    newEmail: "taken@example.com",
    password: PW,
  });
  assert.equal(taken.status, free.status);
  assert.equal(taken.headers.get("location"), free.headers.get("location"));
  assert.equal(mailTo("taken@example.com").length, 1);
  assert.match(mailTo("taken@example.com")[0].subject, /tried to use your email/);
  assert.doesNotMatch(
    mailTo("taken@example.com")[0].text,
    /confirm\//,
    "no confirmation link to the other owner"
  );
  assert.equal(
    mailTo("old@example.com").length,
    1,
    "the old address gets the same notice as in the free case"
  );
  const me = await User.findOne({ email: "old@example.com" });
  assert.notEqual(me.pendingEmail, "taken@example.com");
});

test("an expired confirmation link is refused", async (t) => {
  const { post, base, User } = await signedIn(t);
  await post("/settings/sign-in/email", { newEmail: "late@example.com", password: PW });
  const token = linkIn(mailTo("late@example.com")[0]);
  await User.updateOne(
    { email: "old@example.com" },
    { emailChangeExpiresAt: new Date(Date.now() - 3600_000) }
  );
  const res = await fetch(`${base}/settings/email/confirm/${token}`);
  assert.match(await res.text(), /This link has expired or was already used\./);
  assert.ok(await User.findOne({ email: "old@example.com" }));
});

test("a password change keeps this browser signed in and signs every other one out", async (t) => {
  const { post, fetchWithCookies, base, User } = await signedIn(t);
  const otherCookie = [...fetchWithCookies.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const wrong = await post("/settings/sign-in/password", {
    current: "nope nope nope",
    next: "another long one",
  });
  assert.equal(wrong.status, 400);
  const short = await post("/settings/sign-in/password", { current: PW, next: "short" });
  assert.equal(short.status, 400);
  const before = (await User.findOne({ email: "old@example.com" })).sessionVersion;
  const ok = await post("/settings/sign-in/password", {
    current: PW,
    next: "a brand new passphrase",
  });
  assert.equal(ok.status, 302);
  assert.equal((await User.findOne({ email: "old@example.com" })).sessionVersion, before + 1);
  assert.equal((await fetchWithCookies("/")).status, 200, "this browser stays in");
  const other = await fetch(`${base}/`, { redirect: "manual", headers: { cookie: otherCookie } });
  assert.equal(other.status, 302, "the old cookie is revoked");
  assert.match(mailTo("old@example.com")[0].subject, /password was changed/);
});
