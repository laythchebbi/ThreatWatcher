require("./helpers/env");
const { test, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const ReachCheck = require("../src/models/reachCheck");
const M365Connection = require("../src/models/m365Connection");
const { open } = require("../src/lib/secret-box");
const runner = require("../src/services/reach/runner");
const { createStubReach } = require("../src/services/reach");

const PW = "correct horse battery";
const TENANT = "11111111-1111-1111-1111-111111111111";
const CLIENT = "22222222-2222-2222-2222-222222222222";
const SECRET = "Abc8Q~very.secret-value_1234";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});
afterEach(() => runner.resetSourceFactory());

async function signedIn(t, email = "m@example.com") {
  const models = await withDb(t);
  await ReachCheck.syncIndexes();
  await M365Connection.syncIndexes();
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  await models.User.updateOne({ email }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email });
  return { ...models, ...app, user };
}

const connect = (post, extra = {}) =>
  post("/settings/microsoft", {
    tenantId: TENANT,
    clientId: CLIENT,
    clientSecret: SECRET,
    ...extra,
  });

test("the Microsoft 365 page explains the read-only setup and is in the settings nav", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const res = await fetchWithCookies("/settings/microsoft");
  assert.equal(res.status, 200);
  const html = await res.text();
  for (const s of [
    "ExchangeMessageTrace.Read.All",
    "ThreatHunting.Read.All",
    "8bd644d1-64a1-4d4b-ae52-2e0cbf64e373",
  ])
    assert.ok(html.includes(s), s);
  assert.match(html, /href="\/settings\/microsoft" aria-current="page"/);
  const profile = await (await fetchWithCookies("/settings/profile")).text();
  assert.ok(profile.includes('href="/settings/microsoft"'));
});

test("saving seals the secret, shows only its last four, and keeps it when left blank", async (t) => {
  const { post, fetchWithCookies, user } = await signedIn(t);
  const res = await connect(post, { clicks: "on" });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/microsoft?saved=1");
  const conn = await M365Connection.findOne({ userId: user._id });
  assert.equal(conn.tenantId, TENANT);
  assert.equal(conn.clicks, true);
  assert.ok(!conn.secretBox.includes(SECRET));
  assert.equal(open(conn.secretBox, runner.SECRET_PURPOSE), SECRET);
  const html = await (await fetchWithCookies("/settings/microsoft")).text();
  assert.ok(!html.includes(SECRET), "the page never shows the secret");
  assert.ok(html.includes("1234"));

  const again = await post("/settings/microsoft", {
    tenantId: TENANT,
    clientId: CLIENT,
    clientSecret: "",
  });
  assert.equal(again.status, 302);
  const kept = await M365Connection.findOne({ userId: user._id });
  assert.equal(open(kept.secretBox, runner.SECRET_PURPOSE), SECRET);
  assert.equal(kept.clicks, false, "an unticked box turns clicks off");
});

test("bad IDs or a missing first secret are refused", async (t) => {
  const { post, user } = await signedIn(t);
  const bad = await connect(post, { tenantId: "contoso.onmicrosoft.com" });
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /directory \(tenant\) ID/i);
  const noSecret = await connect(post, { clientSecret: "" });
  assert.equal(noSecret.status, 400);
  assert.equal(await M365Connection.countDocuments({ userId: user._id }), 0);
});

test("test connection records success or the error code", async (t) => {
  const { post, fetchWithCookies, user } = await signedIn(t);
  await connect(post);
  runner.setSourceFactory(() => createStubReach());
  const ok = await post("/settings/microsoft/test", {});
  assert.equal(ok.status, 302);
  assert.ok((await M365Connection.findOne({ userId: user._id })).verifiedAt);

  runner.setSourceFactory(() => ({
    test: async () => Promise.reject(Object.assign(new Error("x"), { code: "unauthorized" })),
  }));
  await post("/settings/microsoft/test", {});
  const conn = await M365Connection.findOne({ userId: user._id });
  assert.equal(conn.lastError, "unauthorized");
  const html = await (await fetchWithCookies("/settings/microsoft")).text();
  assert.match(html, /service principal/i, "the 401 hint names the provisioning step");
});

test("disconnecting deletes the connection", async (t) => {
  const { post, user } = await signedIn(t);
  await connect(post);
  const res = await post("/settings/microsoft/delete", {});
  assert.equal(res.status, 302);
  assert.equal(await M365Connection.countDocuments({ userId: user._id }), 0);
});

test("check mail on a sighting queues it and the domain page shows the counts", async (t) => {
  const { post, fetchWithCookies, user, Domain, Sighting } = await signedIn(t);
  const domain = await Domain.create({ userId: user._id, name: "acme.com", target: 1 });
  const s = await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
  });

  let html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.ok(
    html.includes('href="/settings/microsoft"'),
    "no connection: the row points to settings"
  );

  await connect(post, { clicks: "on" });
  runner.setSourceFactory(() =>
    createStubReach({
      mail: { "acme-c0rp.com": { messages: 3, recipients: 3, delivered: 3 } },
      clicks: { "acme-c0rp.com": { clicks: 1, users: 1, allowed: 1 } },
    })
  );
  const res = await post(
    `/domains/${domain._id}/sightings/${s._id}/reach`,
    {},
    { headers: { accept: "text/html" } }
  );
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), `/domains/${domain._id}`);
  await runner.drain(user._id);

  html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.match(html, /3 recipients · 1 click/);
  assert.match(html, /Mail reached staff/, "the timeline shows the event");
});

test("check mail on another account's sighting is 404", async (t) => {
  const { post, Domain, Sighting, User } = await signedIn(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const d = await Domain.create({ userId: other._id, name: "other.com", target: 1 });
  const s = await Sighting.create({ userId: other._id, domainId: d._id, lookalike: "0ther.com" });
  const res = await post(
    `/domains/${d._id}/sightings/${s._id}/reach`,
    {},
    { headers: { accept: "application/json" } }
  );
  assert.equal(res.status, 404);
  assert.equal(await ReachCheck.countDocuments({}), 0);
});

test("deleting a domain removes its checks", async (t) => {
  const { post, user, Domain, Sighting } = await signedIn(t);
  const d = await Domain.create({ userId: user._id, name: "acme.com", target: 1 });
  const s = await Sighting.create({
    userId: user._id,
    domainId: d._id,
    lookalike: "acme-c0rp.com",
  });
  await ReachCheck.create({
    userId: user._id,
    domainId: d._id,
    sightingId: s._id,
    lookalike: s.lookalike,
    status: "done",
  });
  await post(`/domains/${d._id}/delete`, {});
  assert.equal(await ReachCheck.countDocuments({}), 0);
});

test("deleting the account removes the connection and the checks", async (t) => {
  const { post, user, Domain, Sighting } = await signedIn(t);
  await connect(post);
  const d = await Domain.create({ userId: user._id, name: "acme.com", target: 1 });
  const s = await Sighting.create({
    userId: user._id,
    domainId: d._id,
    lookalike: "acme-c0rp.com",
  });
  await ReachCheck.create({
    userId: user._id,
    domainId: d._id,
    sightingId: s._id,
    lookalike: s.lookalike,
    status: "done",
  });
  const res = await post("/settings/account/delete", { typedEmail: "m@example.com", password: PW });
  assert.equal(res.status, 302);
  assert.equal(await M365Connection.countDocuments({}), 0);
  assert.equal(await ReachCheck.countDocuments({}), 0);
});
