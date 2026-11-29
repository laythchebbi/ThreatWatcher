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

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "ai@example.com", password: PW });
  await models.User.updateOne({ email: "ai@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "ai@example.com" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  return { ...models, app, user, domain };
}

test("signed out, the page sends you to sign in", async (t) => {
  await withDb(t);
  const app = await startApp(t);
  const res = await app.fetchWithCookies("/ai-watch");
  assert.ok([302, 303].includes(res.status));
});

test("the page lists the last run's hosts, verdicts, numbers and cost", async (t) => {
  const { app, user, domain, AiWatchRun, AiWatchState } = await setup(t);
  await AiWatchState.create({
    userId: user._id,
    domainId: domain._id,
    knownPhones: ["+18005550199"],
  });
  await AiWatchRun.create({
    userId: user._id,
    domainId: domain._id,
    startedAt: new Date("2026-11-29T10:00:00Z"),
    finishedAt: new Date("2026-11-29T10:01:00Z"),
    capUsd: 0.05,
    costUsd: 0.0123,
    capped: false,
    providers: [{ id: "anthropic", model: "claude-haiku-5-5", calls: 4 }],
    hosts: [
      {
        host: "www.acme-help.com",
        verdict: "sighting",
        providers: ["anthropic"],
        questions: ["acme corp login"],
      },
      {
        host: "acme-secure-login.com",
        verdict: "unregistered",
        providers: ["anthropic"],
        questions: ["acme corp login"],
      },
      {
        host: "login.acme-corp.com",
        verdict: "owned",
        providers: ["anthropic"],
        questions: ["acme corp login"],
      },
    ],
    phones: [
      { phone: "+18005550199", known: true, newNumber: false, providers: ["anthropic"] },
      { phone: "+18885550100", known: false, newNumber: true, providers: ["anthropic"] },
    ],
  });
  const res = await app.fetchWithCookies("/ai-watch");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /AI answers/);
  assert.match(html, /acme-corp\.com/);
  assert.match(html, /www\.acme-help\.com/);
  assert.match(html, /Not registered/);
  assert.match(html, /Lookalike raised/);
  assert.match(html, /Yours/);
  assert.match(html, /\+18885550100/);
  assert.match(html, /\$0\.0123/);
  assert.match(html, /claude-haiku-5-5/);
  assert.match(html, /aria-current="page"[^>]*>AI answers|href="\/ai-watch" aria-current="page"/);
});

test("without any provider key the page says so", async (t) => {
  const { app } = await setup(t);
  const html = await (await app.fetchWithCookies("/ai-watch")).text();
  assert.match(html, /No AI provider key is set/);
});

test("run now makes the domain due, once a day at most", async (t) => {
  const { app, domain, AiWatchState } = await setup(t);
  const res = await app.post(`/ai-watch/${domain._id}/run`, {});
  assert.equal(res.status, 303);
  const st = await AiWatchState.findOne({ domainId: domain._id }).lean();
  assert.ok(st.nextRunAt.getTime() <= Date.now());
  await AiWatchState.updateOne(
    { _id: st._id },
    { lastRunAt: new Date(), nextRunAt: new Date(Date.now() + 7 * 86400_000) }
  );
  const again = await app.post(`/ai-watch/${domain._id}/run`, {});
  assert.equal(again.headers.get("location"), "/ai-watch?notice=too_soon");
  const after = await AiWatchState.findOne({ domainId: domain._id }).lean();
  assert.ok(after.nextRunAt.getTime() > Date.now(), "not made due again");
});

test("known numbers are saved normalised; junk lines are dropped", async (t) => {
  const { app, domain, AiWatchState } = await setup(t);
  const res = await app.post(`/ai-watch/${domain._id}/phones`, {
    phones: "1-800-555-0199\n+44 20 7946 0958\nnot a number\n",
  });
  assert.equal(res.status, 303);
  const st = await AiWatchState.findOne({ domainId: domain._id }).lean();
  assert.deepEqual(st.knownPhones, ["+18005550199", "+442079460958"]);
});

test("another user's domain is not found", async (t) => {
  const { app, User, Domain } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "northwind.com" });
  const res = await app.post(
    `/ai-watch/${theirs._id}/run`,
    {},
    { headers: { accept: "application/json" } }
  );
  assert.equal(res.status, 404);
});
