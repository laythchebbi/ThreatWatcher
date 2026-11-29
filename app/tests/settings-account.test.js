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

/** One user's worth of rows in every collection a user owns. */
async function seedRows(m, userId) {
  const domain = await m.Domain.create({ userId, name: `d${String(userId).slice(-4)}.com` });
  const sighting = await m.Sighting.create({
    userId,
    domainId: domain._id,
    lookalike: `x${String(userId).slice(-4)}.com`,
  });
  await m.Event.create({
    userId,
    domainId: domain._id,
    sightingId: sighting._id,
    kind: "dns_live",
    severity: "low",
  });
  await m.Mention.create({
    userId,
    domainId: domain._id,
    source: "hibp",
    sourceRef: "hibp:X",
    excerptHash: "h",
  });
  await m.PostureSnapshot.create({
    userId,
    domainId: domain._id,
    checkedAt: new Date(),
    grade: "C",
  });
  await m.ActionLog.create({
    userId,
    domainId: domain._id,
    subject: "sighting",
    subjectId: sighting._id,
    action: "dismiss",
  });
}
const OWNED = ["Domain", "Sighting", "Event", "Mention", "PostureSnapshot", "ActionLog"];

async function setup(t) {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "a@example.com", password: PW });
  const a = await m.User.findOne({ email: "a@example.com" });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  await seedRows(m, a._id);
  await seedRows(m, b._id);
  mailer._reset();
  return { m, app, a, b };
}

test("a mistyped email or a wrong password deletes nothing", async (t) => {
  const { m, app, a } = await setup(t);
  const typo = await app.post("/settings/account/delete", {
    typedEmail: "a@example.co",
    password: PW,
  });
  assert.equal(typo.status, 400);
  assert.match(await typo.text(), /Type your sign-in email exactly to confirm\./);
  const badPw = await app.post("/settings/account/delete", {
    typedEmail: "a@example.com",
    password: "wrong password!",
  });
  assert.equal(badPw.status, 400);
  assert.ok(await m.User.findById(a._id));
  for (const name of OWNED) assert.equal(await m[name].countDocuments({ userId: a._id }), 1, name);
});

test("deleting removes every row the user owns and nobody else's, and signs out", async (t) => {
  const { m, app, a, b } = await setup(t);
  const res = await app.post("/settings/account/delete", {
    typedEmail: "A@Example.com ",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/login?deleted=1");
  assert.equal(await m.User.findById(a._id), null);
  for (const name of OWNED) {
    assert.equal(await m[name].countDocuments({ userId: a._id }), 0, `${name} of A`);
    assert.equal(await m[name].countDocuments({ userId: b._id }), 1, `${name} of B untouched`);
  }
  assert.equal((await app.fetchWithCookies("/")).status, 302, "old cookie no longer works");
  const sent = mailer.outbox.filter((x) => x.to === "a@example.com");
  assert.equal(sent.length, 1);
  assert.match(sent[0].subject, /account was deleted/);
});
