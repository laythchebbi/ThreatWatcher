require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const beacon = require("../src/services/beacon");
const { rateLimit } = require("../src/middleware/rate-limit");
const mailer = require("../src/lib/mailer");

const GIF = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");

beforeEach(() => {
  beacon._reset();
  rateLimit._reset();
  mailer._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  const user = await models.User.create({ email: "r@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  const b = await beacon.createBeacon(user._id, domain);
  return { ...models, ...app, b };
}

function assertUncached(res) {
  assert.equal(res.headers.get("cache-control"), "no-store, max-age=0");
  assert.equal(res.headers.get("pragma"), "no-cache");
  assert.equal(res.headers.get("expires"), "0");
  assert.equal(res.headers.get("etag"), null);
  assert.equal(res.headers.get("cross-origin-resource-policy"), "cross-origin");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.equal(res.headers.get("set-cookie"), null);
}

test("the gif and css serve the same uncached asset for allowed, foreign and unknown tokens", async (t) => {
  const { base, b, Sighting } = await setup(t);
  for (const [path, headers] of [
    [`/s/${b.token}.gif`, { referer: "https://login.acme.com/" }],
    [`/s/${b.token}.gif`, { referer: "https://clone.example/" }],
    [`/s/${"Q".repeat(32)}.gif`, { referer: "https://clone.example/" }],
  ]) {
    const res = await fetch(base + path, { headers });
    assert.equal(res.status, 200, path);
    assert.equal(res.headers.get("content-type"), "image/gif");
    assert.deepEqual(Buffer.from(await res.arrayBuffer()), GIF);
    assertUncached(res);
  }
  const css = await fetch(`${base}/s/${b.token}.css`, {
    headers: { referer: "https://clone2.example/" },
  });
  assert.equal(css.status, 200);
  assert.equal(css.headers.get("content-type"), "text/css; charset=utf-8");
  assert.equal(await css.text(), "/* */\n");
  assertUncached(css);
  const hosts = (await Sighting.find().lean()).map((s) => s.lookalike).sort();
  assert.deepEqual(hosts, ["clone.example", "clone2.example"]);
});

test("a malformed file name is a 404 without touching the database", async (t) => {
  const { base } = await setup(t);
  for (const p of [
    "/s/short.gif",
    `/s/${"A".repeat(32)}.png`,
    `/s/${"A".repeat(31)}!.gif`,
    "/s/",
  ]) {
    const res = await fetch(base + p);
    assert.equal(res.status, 404, p);
  }
});

test("Origin wins over Referer and a load without either only counts", async (t) => {
  const { base, b, Sighting, Beacon } = await setup(t);
  await fetch(`${base}/s/${b.token}.css`, {
    headers: { origin: "https://proxy-clone.example", referer: "https://login.acme.com/" },
  });
  await fetch(`${base}/s/${b.token}.gif`);
  await beacon.flushAllowed();
  assert.deepEqual(
    (await Sighting.find().lean()).map((s) => s.lookalike),
    ["proxy-clone.example"]
  );
  assert.equal((await Beacon.findById(b._id).lean()).stats.noReferrer, 1);
});

test("loads past the per-IP limit still get the asset but are not recorded", async (t) => {
  const { base, b, BeaconHit } = await setup(t);
  const headers = { referer: "https://flood.example/" };
  for (let i = 0; i < 62; i++) {
    const res = await fetch(`${base}/s/${b.token}.gif`, { headers });
    assert.equal(res.status, 200);
    await res.arrayBuffer();
  }
  assert.equal((await BeaconHit.findOne({ host: "flood.example" }).lean()).hits, 60);
});

test("the new event kinds have plain-language labels", () => {
  const { eventLabel } = require("../src/lib/view-helpers");
  assert.notEqual(eventLabel("clone_beacon"), "clone_beacon");
  assert.notEqual(eventLabel("clone_beacon_flood"), "clone_beacon_flood");
});
