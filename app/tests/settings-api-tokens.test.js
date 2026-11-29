require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const tokens = require("../src/services/api-tokens");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const m = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "a@example.com", password: PW });
  const a = await m.User.findOne({ email: "a@example.com" });
  return { m, app, a };
}

test("the tokens page needs sign-in", async (t) => {
  await withDb(t);
  const app = await startApp(t);
  const res = await app.fetchWithCookies("/settings/api-tokens");
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login/);
});

test("the page shows the endpoint and the settings tab", async (t) => {
  const { app } = await setup(t);
  const res = await app.fetchWithCookies("/settings/api-tokens");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /http:\/\/localhost:3000\/mcp/);
  assert.match(html, /href="\/settings\/api-tokens" aria-current="page"/);
  assert.match(html, /No tokens yet/);
});

test("creating shows the token once; the list shows only its prefix", async (t) => {
  const { m, app, a } = await setup(t);
  const res = await app.post("/settings/api-tokens", {
    name: "Claude Desktop",
    expiresInDays: "90",
  });
  assert.equal(res.status, 201);
  const html = await res.text();
  const token = html.match(/tw_[A-Za-z0-9_-]{43}/)[0];
  assert.equal((await tokens.verifyToken(token)).result, "ok");
  assert.equal(await m.ApiToken.countDocuments({ userId: a._id }), 1);

  const again = await (await app.fetchWithCookies("/settings/api-tokens")).text();
  assert.ok(!again.includes(token), "token not shown a second time");
  assert.match(again, /Claude Desktop/);
  assert.ok(again.includes(token.slice(0, 10)), "prefix listed");
});

test("a bad name or expiry is refused with the reason", async (t) => {
  const { m, app } = await setup(t);
  const blank = await app.post("/settings/api-tokens", { name: " ", expiresInDays: "90" });
  assert.equal(blank.status, 400);
  assert.match(await blank.text(), /Name the token/);
  const odd = await app.post("/settings/api-tokens", { name: "x", expiresInDays: "7" });
  assert.equal(odd.status, 400);
  assert.equal(await m.ApiToken.countDocuments(), 0);
});

test("revoke deletes the token; another user cannot revoke it", async (t) => {
  const { m, app, a } = await setup(t);
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const mine = await tokens.createToken(a, { name: "mine", expiresInDays: 30 });
  const theirs = await tokens.createToken(b, { name: "theirs", expiresInDays: 30 });

  const cross = await app.post(`/settings/api-tokens/${theirs.id}/revoke`, {});
  assert.equal(cross.status, 404);
  assert.ok(await m.ApiToken.findById(theirs.id));

  const res = await app.post(`/settings/api-tokens/${mine.id}/revoke`, {});
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/api-tokens?revoked=1");
  assert.equal(await m.ApiToken.findById(mine.id), null);
});

test("a foreign Origin cannot create a token", async (t) => {
  const { m, app } = await setup(t);
  const res = await app.post(
    "/settings/api-tokens",
    { name: "x", expiresInDays: "30" },
    { headers: { origin: "https://evil.example" } }
  );
  assert.equal(res.status, 403);
  assert.equal(await m.ApiToken.countDocuments(), 0);
});

test("deleting the account deletes its tokens", async (t) => {
  const { m, app, a } = await setup(t);
  await tokens.createToken(a, { name: "x", expiresInDays: 30 });
  const res = await app.post("/settings/account/delete", {
    typedEmail: "a@example.com",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.equal(await m.ApiToken.countDocuments({ userId: a._id }), 0);
});
