require("./helpers/env");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

// A throwaway feed key and a fake Defender app, set before the app reads its config.
const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-blockroutes-"));
const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
process.env.BLOCK_FEED_KEY_FILE = path.join(keyDir, "feed.pem");
fs.writeFileSync(
  process.env.BLOCK_FEED_KEY_FILE,
  privateKey.export({ type: "pkcs8", format: "pem" })
);
process.env.BLOCK_MDE_CLIENT_ID = "11111111-2222-3333-4444-555555555555";
process.env.BLOCK_MDE_CLIENT_SECRET = "not-a-real-secret";

const { test, beforeEach, after } = require("node:test");
const assert = require("node:assert/strict");
const { withBlockingDb } = require("./helpers/blocking");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const feed = require("../src/services/blocking/feed");
const entra = require("../src/services/blocking/entra");
const jobs = require("../src/services/blocking/jobs");

after(() => fs.rmSync(keyDir, { recursive: true, force: true }));
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

const PW = "correct horse battery";
const TENANT = "8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";

async function signedIn(t) {
  const models = await withBlockingDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "blk@example.com", password: PW });
  await models.User.updateOne({ email: "blk@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "blk@example.com" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
  });
  return { ...models, ...app, user, domain, sighting };
}

const html = async (res) => {
  assert.equal(res.status, 200);
  return res.text();
};

test("the blocking pages need a signed-in user", async (t) => {
  const { base } = await signedIn(t);
  const res = await fetch(`${base}/blocking`, { redirect: "manual" });
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /^\/login\?next=/);
});

test("the page lists the open sighting as a candidate and shows setup for both paths", async (t) => {
  const { fetchWithCookies, sighting } = await signedIn(t);
  const page = await html(await fetchWithCookies("/blocking"));
  assert.ok(page.includes("acme-c0rp.com"));
  assert.ok(page.includes(`/blocking/confirm/${sighting._id}`));
  assert.match(page, /Defender for Endpoint/);
  assert.match(page, /Tenant Allow\/Block List/);
  assert.ok(page.includes("/blocking/script"), "script download link");
  assert.ok(page.includes('href="/blocking/defender/connect"'), "admin sign-in link");
  assert.doesNotMatch(page, /name="tenantId"/, "no typed tenant ID");
  assert.ok(page.includes(feed.publicJwk(privateKey).kid), "public key id shown");
});

test("the confirm page warns what will happen and refuses own domains outright", async (t) => {
  const { fetchWithCookies, sighting, Sighting, user, domain } = await signedIn(t);
  const page = await html(await fetchWithCookies(`/blocking/confirm/${sighting._id}`));
  assert.match(page, /acme-c0rp\.com/);
  assert.match(page, /name="confirmed"/);
  assert.match(page, /24 hours/);
  assert.match(page, /quarantine/i);
  const own = await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "www.acme-corp.com",
  });
  const refused = await html(await fetchWithCookies(`/blocking/confirm/${own._id}`));
  assert.match(refused, /own watched domains/);
  assert.doesNotMatch(refused, /name="confirmed"/);
  const missing = await fetchWithCookies("/blocking/confirm/6750aa00aa00aa00aa00aa00");
  assert.equal(missing.status, 404);
});

test("confirming creates a pending block; unchecked confirmation is refused", async (t) => {
  const { post, BlockEntry, sighting } = await signedIn(t);
  const refused = await post("/blocking/entries", { sightingId: String(sighting._id), days: "30" });
  assert.equal(refused.status, 400);
  assert.match(await refused.text(), /Tick the box/);
  assert.equal(await BlockEntry.countDocuments(), 0);

  const res = await post("/blocking/entries", {
    sightingId: String(sighting._id),
    days: "30",
    url: "https://acme-c0rp.com/login",
    confirmed: "yes",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/blocking?notice=pending");
  const e = await BlockEntry.findOne();
  assert.equal(e.status, "pending");
  assert.equal(e.url, "https://acme-c0rp.com/login");
  assert.equal(mailer.outbox.filter((m) => /^Block pending/.test(m.subject)).length, 1);
});

test("cancel, renew and remove work from the page and show in the audit log", async (t) => {
  const { post, fetchWithCookies, BlockEntry, sighting } = await signedIn(t);
  await post("/blocking/entries", {
    sightingId: String(sighting._id),
    days: "30",
    confirmed: "yes",
  });
  const e = await BlockEntry.findOne();
  assert.equal((await post(`/blocking/entries/${e._id}/renew`, { days: "60" })).status, 302);
  assert.equal((await post(`/blocking/entries/${e._id}/cancel`, {})).status, 302);
  assert.equal((await BlockEntry.findById(e._id)).status, "removed");
  const page = await html(await fetchWithCookies("/blocking"));
  for (const a of ["confirm", "renew", "cancel"]) assert.match(page, new RegExp(`>${a}<`));
  const bad = await post(`/blocking/entries/${e._id}/remove`, {});
  assert.equal(bad.status, 302);
  assert.match(bad.headers.get("location"), /notice=not_active/);
});

test("partner list, warning period and Defender settings are saved", async (t) => {
  const { post, BlockConfig, user } = await signedIn(t);
  await post("/blocking/partners", { partners: "fabrikam.com\nwoodgrove.ca" });
  await post("/blocking/warn", { hours: "48" });
  const noTenant = await post("/blocking/defender", { enabled: "on" });
  assert.match(noTenant.headers.get("location"), /notice=no_tenant/);
  // a tenant ID in the form is ignored: only a verified admin sign-in binds one
  await post("/blocking/defender", { tenantId: TENANT, enabled: "on" });
  const zero = await post("/blocking/warn", { hours: "0" });
  assert.match(zero.headers.get("location"), /notice=invalid_hours/);
  const cfg = await BlockConfig.findOne({ userId: user._id });
  assert.deepEqual([...cfg.partners], ["fabrikam.com", "woodgrove.ca"]);
  assert.equal(cfg.warnHours, 48);
  assert.equal(cfg.defender.tenantId, undefined);
  assert.equal(cfg.defender.enabled, false);
});

/** Run the connect flow with Microsoft's token endpoint stubbed to return `claims`. */
async function connect(app, t, claimsFor) {
  const start = await app.fetchWithCookies("/blocking/defender/connect");
  assert.equal(start.status, 302);
  const to = new URL(start.headers.get("location"));
  assert.equal(to.host, "login.microsoftonline.com");
  const state = to.searchParams.get("state");
  const nonce = to.searchParams.get("nonce");
  const real = entra.redeemCode;
  entra.redeemCode = async () => {
    const claims = claimsFor(nonce);
    const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
    return `${b({ alg: "RS256" })}.${b(claims)}.x`;
  };
  t.after(() => (entra.redeemCode = real));
  return { state, nonce };
}

const adminClaims = (nonce, over = {}) => ({
  aud: process.env.BLOCK_MDE_CLIENT_ID,
  iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
  tid: TENANT,
  oid: "aaaaaaaa-0000-1111-2222-bbbbbbbbbbbb",
  nonce,
  exp: Math.floor(Date.now() / 1000) + 600,
  wids: ["194ae4cb-b126-40b2-bd5b-6091b380977d"],
  ...over,
});

test("a tenant is connected only through a verified admin sign-in", async (t) => {
  const app = await signedIn(t);
  const { BlockConfig, user, BlockAudit } = app;
  const { state } = await connect(app, t, (n) => adminClaims(n));
  // wrong state: refused, and the real state is spent
  let res = await app.fetchWithCookies(`/blocking/defender/callback?code=c&state=forged`);
  assert.match(res.headers.get("location"), /notice=signin_failed/);
  res = await app.fetchWithCookies(`/blocking/defender/callback?code=c&state=${state}`);
  assert.match(res.headers.get("location"), /notice=signin_failed/, "state is single use");

  const again = await connect(app, t, (n) => adminClaims(n));
  res = await app.fetchWithCookies(`/blocking/defender/callback?code=c&state=${again.state}`);
  assert.match(res.headers.get("location"), /notice=defender_bound/);
  const cfg = await BlockConfig.findOne({ userId: user._id });
  assert.equal(cfg.defender.tenantId, TENANT);
  assert.equal(cfg.defender.enabled, false);
  const row = await BlockAudit.findOne({ action: "defender_connect" });
  assert.equal(row.detail.by.role, "Security Administrator");

  const page = await html(await app.fetchWithCookies("/blocking"));
  assert.ok(page.includes(`login.microsoftonline.com/${TENANT}/v2.0/adminconsent`), "step 2 link");
  await app.post("/blocking/defender", { enabled: "on" });
  assert.equal((await BlockConfig.findOne({ userId: user._id })).defender.enabled, true);
});

test("a non-admin sign-in or an unverified account cannot connect a tenant", async (t) => {
  const app = await signedIn(t);
  const { state } = await connect(app, t, (n) => adminClaims(n, { wids: [] }));
  const res = await app.fetchWithCookies(`/blocking/defender/callback?code=c&state=${state}`);
  assert.match(res.headers.get("location"), /notice=not_admin/);
  assert.equal(
    (await app.BlockConfig.findOne({ userId: app.user._id }))?.defender?.tenantId,
    undefined
  );
  await app.User.updateOne({ _id: app.user._id }, { emailVerifiedAt: null });
  const blocked = await app.fetchWithCookies("/blocking/defender/connect");
  assert.doesNotMatch(String(blocked.headers.get("location")), /microsoftonline/);
});

test("the feed token is shown once; the feed is signed and only lists active entries", async (t) => {
  const { post, base, user, sighting, Domain, BlockConfig, BlockAudit } = await signedIn(t);
  const rotated = await post("/blocking/feed/token", {});
  assert.equal(rotated.status, 200);
  const page = await rotated.text();
  const m = page.match(/data-feed-token>([A-Za-z0-9_-]{43})</);
  assert.ok(m, "token on the page");
  const token = m[1];
  const pull = (tok) =>
    fetch(`${base}/blocking/feed`, { headers: { authorization: `Bearer ${tok}` } });

  await post("/blocking/warn", { hours: "1" });
  await post("/blocking/entries", {
    sightingId: String(sighting._id),
    days: "30",
    confirmed: "yes",
  });
  let res = await pull(token);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  let payload = feed.verifyFeed(await res.json(), feed.publicJwk(privateKey));
  assert.ok(payload, "signature verifies");
  assert.equal(payload.account, String(user._id));
  assert.equal(payload.entries.length, 0, "pending entries are not in the feed");
  assert.deepEqual(payload.protected, ["acme-corp.com"]);

  await jobs.runTick({ now: new Date(Date.now() + 2 * 3600_000), client: null });
  res = await pull(token);
  payload = feed.verifyFeed(await res.json(), feed.publicJwk(privateKey));
  assert.deepEqual(
    payload.entries.map((e) => e.value),
    ["acme-c0rp.com", "*.acme-c0rp.com", "acme-c0rp.com"]
  );
  assert.ok((await BlockConfig.findOne({ userId: user._id })).feed.lastPulledAt);
  assert.equal(
    await BlockAudit.countDocuments({ action: "feed_pull" }),
    1,
    "one pull audit per day"
  );

  // a host that became a watched domain since the last cleanup is held back at once
  await Domain.create({ userId: user._id, name: "acme-c0rp.com" });
  payload = feed.verifyFeed(await (await pull(token)).json(), feed.publicJwk(privateKey));
  assert.equal(payload.entries.length, 0);
  await Domain.deleteOne({ userId: user._id, name: "acme-c0rp.com" });

  assert.equal((await fetch(`${base}/blocking/feed`)).status, 401, "no token");
  assert.equal((await pull("x".repeat(43))).status, 401, "unknown token");
  const inPath = await fetch(`${base}/blocking/feed/${token}`, { redirect: "manual" });
  assert.equal(inPath.status, 302, "a token in the path is not accepted");
  assert.match(inPath.headers.get("location"), /^\/login/);
  await post("/blocking/feed/token", {});
  assert.equal((await pull(token)).status, 401, "old token revoked");
});

test("the script downloads as a file and the config comes prefilled with the pinned key", async (t) => {
  const { fetchWithCookies, user } = await signedIn(t);
  const res = await fetchWithCookies("/blocking/script");
  assert.equal(res.status, 200);
  assert.match(
    res.headers.get("content-disposition"),
    /attachment; filename="Sync-ThreatWatcherBlockList\.ps1"/
  );
  assert.match(await res.text(), /function Test-FeedSignature/);
  const cfgRes = await fetchWithCookies("/blocking/script/config.json");
  assert.match(cfgRes.headers.get("content-disposition"), /attachment/);
  const cfg = await cfgRes.json();
  const jwk = feed.publicJwk(privateKey);
  assert.equal(cfg.AccountId, String(user._id));
  assert.deepEqual(cfg.PublicKey, jwk);
  assert.match(cfg.FeedUrl, /\/blocking\/feed$/);
  assert.match(cfg.FeedToken, /^<paste/);
});

test("account deletion removes blocking rows", async (t) => {
  const { post, sighting, BlockEntry, BlockAudit, BlockConfig } = await signedIn(t);
  await post("/blocking/entries", {
    sightingId: String(sighting._id),
    days: "30",
    confirmed: "yes",
  });
  const res = await post("/settings/account/delete", {
    typedEmail: "blk@example.com",
    password: PW,
  });
  assert.equal(res.status, 302);
  assert.equal(await BlockEntry.countDocuments(), 0);
  assert.equal(await BlockAudit.countDocuments(), 0);
  assert.equal(await BlockConfig.countDocuments(), 0);
});
