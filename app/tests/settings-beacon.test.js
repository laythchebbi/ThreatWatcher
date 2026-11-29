require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const beacon = require("../src/services/beacon");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
  beacon._reset();
});

async function signedIn(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "s@example.com", password: PW });
  const user = await models.User.findOne({ email: "s@example.com" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  return { ...models, ...app, user, domain };
}

test("the beacon page needs a signed-in user and has a settings tab", async (t) => {
  const { base, fetchWithCookies } = await signedIn(t);
  const anon = await fetch(`${base}/settings/beacon`, { redirect: "manual" });
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /^\/login\?next=/);
  const profile = await (await fetchWithCookies("/settings/profile")).text();
  assert.match(profile, /href="\/settings\/beacon"/);
});

test("the page explains the Microsoft 365 limit and what the beacon cannot catch", async (t) => {
  const { fetchWithCookies } = await signedIn(t);
  const html = await (await fetchWithCookies("/settings/beacon")).text();
  assert.match(html, /Microsoft 365/);
  assert.match(html, /custom CSS/);
  assert.match(
    html,
    /learn\.microsoft\.com\/entra\/fundamentals\/reference-company-branding-css-template/
  );
  assert.match(html, /cannot catch/i);
  assert.match(html, /acme\.com/);
  assert.match(html, /Create beacon/);
});

test("creating a beacon shows the three snippets with the token", async (t) => {
  const { fetchWithCookies, post, domain, Beacon } = await signedIn(t);
  const res = await post(`/settings/beacon/${domain._id}/create`, {});
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/settings/beacon?created=1");
  const b = await Beacon.findOne({ domainId: domain._id }).lean();
  const html = await (await fetchWithCookies("/settings/beacon?created=1")).text();
  assert.ok(html.includes(`/s/${b.token}.gif`));
  assert.ok(html.includes(`/s/${b.token}.css`));
  assert.ok(
    html.includes("referrerpolicy=&#34;origin&#34;") ||
      html.includes("referrerpolicy=&quot;origin&quot;")
  );
  assert.ok(html.includes("@import"));
  assert.match(html, /\*\.acme\.com/);
});

test("the allowed list is validated and saved; rotate makes a new token", async (t) => {
  const { post, domain, Beacon } = await signedIn(t);
  await post(`/settings/beacon/${domain._id}/create`, {});
  const b = await Beacon.findOne({ domainId: domain._id }).lean();
  const bad = await post(`/settings/beacon/${b._id}/allowed`, { hosts: "acme.com\nhttps://x/" });
  assert.equal(bad.status, 400);
  assert.match(await bad.text(), /is not a host name/);
  assert.deepEqual((await Beacon.findById(b._id).lean()).allowedHosts, ["acme.com", "*.acme.com"]);
  const ok = await post(`/settings/beacon/${b._id}/allowed`, {
    hosts: "acme.com\n*.acme.com\nsso.partner.net",
  });
  assert.equal(ok.status, 302);
  assert.deepEqual((await Beacon.findById(b._id).lean()).allowedHosts, [
    "acme.com",
    "*.acme.com",
    "sso.partner.net",
  ]);
  const rot = await post(`/settings/beacon/${b._id}/rotate`, {});
  assert.equal(rot.status, 302);
  assert.notEqual((await Beacon.findById(b._id).lean()).token, b.token);
});

test("foreign hosts are listed and Allow this host adds them to the list", async (t) => {
  const { fetchWithCookies, post, domain, Beacon, BeaconHit, Sighting } = await signedIn(t);
  await post(`/settings/beacon/${domain._id}/create`, {});
  const b = await Beacon.findOne({ domainId: domain._id }).lean();
  await beacon.recordHit({
    token: b.token,
    headers: { referer: "https://acme-portal.example/" },
    ip: "8.8.8.8",
  });
  const html = await (await fetchWithCookies("/settings/beacon")).text();
  assert.match(html, /acme-portal\.example/);
  const hit = await BeaconHit.findOne().lean();
  const res = await post(`/settings/beacon/${b._id}/allow/${hit._id}`, {});
  assert.equal(res.status, 302);
  assert.ok((await Beacon.findById(b._id).lean()).allowedHosts.includes("acme-portal.example"));
  assert.equal(
    (await Sighting.findOne({ lookalike: "acme-portal.example" }).lean()).state,
    "dismissed"
  );
});

test("another user's beacon or domain is a 404", async (t) => {
  const { post, User, Domain, Beacon } = await signedIn(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const od = await Domain.create({ userId: other._id, name: "other.com" });
  const ob = await beacon.createBeacon(other._id, od);
  assert.equal((await post(`/settings/beacon/${od._id}/create`, {})).status, 404);
  assert.equal((await post(`/settings/beacon/${ob._id}/rotate`, {})).status, 404);
  assert.equal(
    (await post(`/settings/beacon/${ob._id}/allowed`, { hosts: "evil.com" })).status,
    404
  );
  assert.equal((await post(`/settings/beacon/not-an-id/rotate`, {})).status, 404);
  assert.deepEqual((await Beacon.findById(ob._id).lean()).allowedHosts, [
    "other.com",
    "*.other.com",
  ]);
});
