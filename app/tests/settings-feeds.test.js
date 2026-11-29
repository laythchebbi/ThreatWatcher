require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const box = require("../src/services/intel/secret-box");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t, { verified = true } = {}) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "f@example.com", password: PW });
  if (verified) await models.User.updateOne({}, { emailVerifiedAt: new Date() });
  return { ...models, ...app };
}

const SENTINEL = {
  tenantId: "11111111-2222-4333-8444-555555555555",
  clientId: "66666666-7777-4888-9999-000000000000",
  clientSecret: "very-secret-value-123",
  workspaceId: "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
  ingestEndpoint: "https://tw-a1.canadacentral-1.ingest.monitor.azure.com/",
  dcrImmutableId: "dcr-0123456789abcdef0123456789abcdef",
  streamName: "Custom-ThreatWatcherEvents",
  eventsEnabled: "on",
  indicatorsEnabled: "on",
};

test("the feeds page needs a signed-in user", async (t) => {
  await withDb(t);
  const { fetchWithCookies } = await startApp(t);
  const res = await fetchWithCookies("/settings/feeds");
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login/);
});

test("the page shows the API root, the collection id and a Feeds tab", async (t) => {
  const { fetchWithCookies, IntelFeed } = await signedIn(t);
  const res = await fetchWithCookies("/settings/feeds");
  assert.equal(res.status, 200);
  const html = await res.text();
  const feed = await IntelFeed.findOne();
  assert.ok(html.includes("http://localhost:3000/taxii2/feed/"));
  assert.ok(html.includes(feed.taxii.collectionId));
  assert.match(html, /href="\/settings\/feeds" aria-current="page"/);
  assert.match(html, /TLP:AMBER/);
});

test("a token is shown once, then only its last four characters", async (t) => {
  const { post, fetchWithCookies, IntelFeed, base } = await signedIn(t);
  const res = await post("/settings/feeds/taxii/token", {});
  assert.equal(res.status, 200);
  const html = await res.text();
  const token = html.match(/twx_[A-Za-z0-9_-]{43}/)[0];
  const again = await (await fetchWithCookies("/settings/feeds")).text();
  assert.ok(!again.includes(token));
  assert.ok(again.includes(token.slice(-4)));
  const feed = await IntelFeed.findOne();
  const ok = await fetch(`${base}/taxii2/feed/collections/${feed.taxii.collectionId}/`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(ok.status, 200);

  // Rotate: the old token stops working.
  const rotated = (await (await post("/settings/feeds/taxii/token", {})).text()).match(
    /twx_[A-Za-z0-9_-]{43}/
  )[0];
  assert.notEqual(rotated, token);
  const old = await fetch(`${base}/taxii2/`, { headers: { authorization: `Bearer ${token}` } });
  assert.equal(old.status, 401);

  // Turn off: no token works.
  const off = await post("/settings/feeds/taxii/revoke", {});
  assert.equal(off.status, 302);
  const gone = await fetch(`${base}/taxii2/`, { headers: { authorization: `Bearer ${rotated}` } });
  assert.equal(gone.status, 401);
});

test("an unverified account cannot create a token", async (t) => {
  const { post, IntelFeed } = await signedIn(t, { verified: false });
  const res = await post("/settings/feeds/taxii/token", {});
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /verify=1/);
  assert.equal(await IntelFeed.countDocuments({ "taxii.tokenHash": { $type: "string" } }), 0);
});

test("the minimum severity is saved; an unknown one is refused", async (t) => {
  const { post, IntelFeed } = await signedIn(t);
  assert.equal((await post("/settings/feeds/scope", { minSeverity: "high" })).status, 302);
  assert.equal((await IntelFeed.findOne()).minSeverity, "high");
  assert.equal((await post("/settings/feeds/scope", { minSeverity: "urgent" })).status, 400);
  assert.equal((await IntelFeed.findOne()).minSeverity, "high");
});

test("the Sentinel form saves normalised values and seals the secret", async (t) => {
  const { post, fetchWithCookies, IntelFeed } = await signedIn(t);
  const res = await post("/settings/feeds/sentinel", SENTINEL);
  assert.equal(res.status, 302);
  const s = (await IntelFeed.findOne()).sentinel;
  assert.equal(s.workspaceId, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
  assert.equal(s.ingestEndpoint, "https://tw-a1.canadacentral-1.ingest.monitor.azure.com");
  assert.equal(s.eventsEnabled, true);
  assert.equal(s.indicatorsEnabled, true);
  assert.ok(!s.secretSealed.includes(SENTINEL.clientSecret));
  assert.equal(box.open(s.secretSealed), SENTINEL.clientSecret);
  const html = await (await fetchWithCookies("/settings/feeds")).text();
  assert.ok(!html.includes(SENTINEL.clientSecret), "secret never rendered back");
  assert.match(html, /A client secret is stored/);
});

test("a blank secret keeps the stored one; switches turn off when unticked", async (t) => {
  const { post, IntelFeed } = await signedIn(t);
  await post("/settings/feeds/sentinel", SENTINEL);
  const { eventsEnabled: _e, indicatorsEnabled: _i, ...rest } = SENTINEL;
  await post("/settings/feeds/sentinel", { ...rest, clientSecret: "" });
  const s = (await IntelFeed.findOne()).sentinel;
  assert.equal(box.open(s.secretSealed), SENTINEL.clientSecret);
  assert.equal(s.eventsEnabled, false);
  assert.equal(s.indicatorsEnabled, false);
});

test("a new workspace or DCR resets that push's cursor", async (t) => {
  const { post, IntelFeed } = await signedIn(t);
  await post("/settings/feeds/sentinel", SENTINEL);
  await IntelFeed.updateOne(
    {},
    {
      $set: {
        "sentinel.indicatorCursor": { at: new Date(), id: "indicator--x" },
        "sentinel.eventCursor": { at: new Date() },
      },
    }
  );
  await post("/settings/feeds/sentinel", {
    ...SENTINEL,
    workspaceId: "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  });
  let s = (await IntelFeed.findOne()).sentinel;
  assert.equal(s.indicatorCursor?.at, undefined);
  assert.ok(s.eventCursor.at, "events cursor kept");
  await post("/settings/feeds/sentinel", {
    ...SENTINEL,
    workspaceId: "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    dcrImmutableId: "dcr-ffffffffffffffffffffffffffffffff",
  });
  s = (await IntelFeed.findOne()).sentinel;
  assert.equal(s.eventCursor?.at, undefined);
});

test("bad Sentinel values are refused with a message and nothing is saved", async (t) => {
  const { post, IntelFeed } = await signedIn(t);
  const cases = [
    [{ tenantId: "contoso.onmicrosoft.com" }, /Tenant ID must be a GUID/],
    [{ ingestEndpoint: "https://evil.example.com" }, /ingest\.monitor\.azure\.com/],
    [{ ingestEndpoint: "http://tw-a1.eastus-1.ingest.monitor.azure.com" }, /ingest\.monitor/],
    [{ dcrImmutableId: "dcr-123" }, /DCR immutable ID/],
    [{ streamName: "MyStream" }, /stream name/],
    [{ clientSecret: "" }, /Enter the client secret/],
  ];
  for (const [patch, re] of cases) {
    const res = await post("/settings/feeds/sentinel", { ...SENTINEL, ...patch });
    assert.equal(res.status, 400, JSON.stringify(patch));
    assert.match(await res.text(), re);
  }
  assert.equal((await IntelFeed.findOne()).sentinel?.tenantId, undefined);
});

test("removing the Sentinel connection clears it", async (t) => {
  const { post, IntelFeed } = await signedIn(t);
  await post("/settings/feeds/sentinel", SENTINEL);
  assert.equal((await post("/settings/feeds/sentinel/remove", {})).status, 302);
  const s = (await IntelFeed.findOne()).sentinel;
  assert.equal(s?.tenantId, undefined);
  assert.equal(s?.secretSealed, undefined);
  assert.notEqual(s?.eventsEnabled, true);
});

test("deleting the account deletes the feed and its collection", async (t) => {
  const { post, IntelFeed, StixObject, User } = await signedIn(t);
  await post("/settings/feeds/taxii/token", {});
  await StixObject.create({
    userId: (await User.findOne())._id,
    stixId: "x",
    type: "indicator",
    fingerprint: "f",
    version: "v",
    dateAdded: new Date(),
    object: {},
  });
  const res = await post("/settings/account/delete", { typedEmail: "f@example.com", password: PW });
  assert.equal(res.status, 302);
  assert.equal(await IntelFeed.countDocuments(), 0);
  assert.equal(await StixObject.countDocuments(), 0);
});
