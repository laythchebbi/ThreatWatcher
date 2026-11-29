require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const beacon = require("../src/services/beacon");

const H = 3600_000;
const T0 = new Date("2026-11-29T10:00:00Z");
const at = (ms) => new Date(T0.getTime() + ms);
const ref = (host) => ({ referer: `https://${host}/`, "sec-fetch-dest": "image" });

beforeEach(() => beacon._reset());

async function setup(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "b@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme.com" });
  const b = await beacon.createBeacon(user._id, domain);
  return { ...models, user, domain, b };
}

test("createBeacon makes one 32-character token per domain with the default allowed list", async (t) => {
  const { b, user, domain, Beacon } = await setup(t);
  assert.match(b.token, /^[A-Za-z0-9_-]{32}$/);
  assert.deepEqual([...b.allowedHosts], ["acme.com", "*.acme.com"]);
  const again = await beacon.createBeacon(user._id, domain);
  assert.equal(again.token, b.token);
  assert.equal(await Beacon.countDocuments(), 1);
});

test("an allowed load only counts; a foreign load opens a critical sighting and one event", async (t) => {
  const { b, Sighting, Event, BeaconHit, Beacon } = await setup(t);
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("login.acme.com"),
      ip: "1.1.1.1",
      now: T0,
    }),
    "allowed"
  );
  assert.equal(await Sighting.countDocuments(), 0);

  const r = await beacon.recordHit({
    token: b.token,
    headers: ref("acme-secure.pages.dev"),
    ip: "2.2.2.2",
    now: T0,
  });
  assert.equal(r, "foreign");
  const s = await Sighting.findOne({ lookalike: "acme-secure.pages.dev" }).lean();
  assert.equal(s.severity, "critical");
  assert.equal(s.state, "open");
  assert.equal(String(s.domainId), String(b.domainId));
  const events = await Event.find().lean();
  assert.equal(events.length, 1);
  assert.equal(events[0].kind, "clone_beacon");
  assert.equal(events[0].severity, "critical");
  assert.equal(events[0].payload.lookalike, "acme-secure.pages.dev");
  assert.equal(events[0].payload.referrer, "https://acme-secure.pages.dev");
  assert.equal(events[0].alertedAt, undefined);

  // Same host again: counted, no second event.
  await beacon.recordHit({
    token: b.token,
    headers: { referer: "https://acme-secure.pages.dev/x" },
    ip: "3.3.3.3",
    now: at(60_000),
  });
  assert.equal(await Event.countDocuments(), 1);
  const hit = await BeaconHit.findOne({ host: "acme-secure.pages.dev" }).lean();
  assert.equal(hit.hits, 2);
  assert.equal(hit.browserHits, 1);
  assert.equal(hit.createdSighting, true);

  await beacon.flushAllowed();
  const fresh = await Beacon.findById(b._id).lean();
  assert.equal(fresh.stats.allowed, 1);
  assert.equal(fresh.stats.foreign, 2);
});

test("a host still loading the beacon after 24 h raises one repeat event", async (t) => {
  const { b, Event } = await setup(t);
  await beacon.recordHit({ token: b.token, headers: ref("evil.example"), ip: "2.2.2.2", now: T0 });
  await beacon.recordHit({
    token: b.token,
    headers: ref("evil.example"),
    ip: "2.2.2.2",
    now: at(23 * H),
  });
  assert.equal(await Event.countDocuments(), 1);
  await beacon.recordHit({
    token: b.token,
    headers: ref("evil.example"),
    ip: "2.2.2.2",
    now: at(25 * H),
  });
  const events = await Event.find().sort({ at: 1 }).lean();
  assert.equal(events.length, 2);
  assert.equal(events[1].payload.repeat, true);
  assert.equal(events[1].payload.hits, 2);
});

test("no referrer, local and benign hosts only count; invalid and unknown tokens record nothing", async (t) => {
  const { b, Sighting, Beacon } = await setup(t);
  assert.equal(
    await beacon.recordHit({ token: b.token, headers: {}, ip: "1.1.1.1", now: T0 }),
    "none"
  );
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("localhost:3000"),
      ip: "1.1.1.1",
      now: T0,
    }),
    "local"
  );
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("acme-com.translate.goog"),
      ip: "1.1.1.1",
      now: T0,
    }),
    "benign"
  );
  assert.equal(
    await beacon.recordHit({ token: b.token, headers: { referer: "%%%" }, ip: "1.1.1.1", now: T0 }),
    "invalid"
  );
  assert.equal(
    await beacon.recordHit({
      token: "Z".repeat(32),
      headers: ref("evil.example"),
      ip: "1.1.1.1",
      now: T0,
    }),
    "unknown"
  );
  assert.equal(await Sighting.countDocuments(), 0);
  await beacon.flushAllowed();
  const fresh = await Beacon.findById(b._id).lean();
  assert.equal(fresh.stats.noReferrer, 1);
  assert.equal(fresh.stats.local, 1);
  assert.equal(fresh.stats.benign, 1);
});

test("a lookalike the watch cycle already knows is raised to critical, ignored ones stay quiet", async (t) => {
  const { b, user, domain, Sighting, Event } = await setup(t);
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-login.com",
    severity: "medium",
  });
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-ours.com",
    severity: "low",
    state: "ignored",
  });
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-ok.com",
    severity: "critical",
    state: "dismissed",
    dismissedAtSeverity: "critical",
  });
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-was.com",
    severity: "low",
    state: "dismissed",
    dismissedAtSeverity: "low",
  });
  for (const h of ["acme-login.com", "acme-ours.com", "acme-ok.com", "acme-was.com"])
    await beacon.recordHit({ token: b.token, headers: ref(h), ip: `9.9.9.${h.length}`, now: T0 });
  const byName = Object.fromEntries((await Sighting.find().lean()).map((s) => [s.lookalike, s]));
  assert.equal(byName["acme-login.com"].severity, "critical");
  assert.equal(byName["acme-login.com"].state, "open");
  assert.equal(byName["acme-ours.com"].state, "ignored");
  assert.equal(byName["acme-ok.com"].state, "dismissed");
  assert.equal(byName["acme-was.com"].state, "open");
  const hosts = (await Event.find().lean()).map((e) => e.payload.lookalike).sort();
  assert.deepEqual(hosts, ["acme-login.com", "acme-was.com"]);
});

test("one IP can report at most 3 new hosts an hour and 60 loads a minute", async (t) => {
  const { b, Sighting, BeaconHit } = await setup(t);
  for (const h of ["a1.example", "a2.example", "a3.example", "a4.example"])
    await beacon.recordHit({ token: b.token, headers: ref(h), ip: "6.6.6.6", now: T0 });
  assert.equal(await Sighting.countDocuments(), 3);
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("a5.example"),
      ip: "6.6.6.6",
      now: at(H),
    }),
    "foreign"
  );
  assert.equal(await Sighting.countDocuments(), 4);

  let limited = 0;
  for (let i = 0; i < 65; i++) {
    const r = await beacon.recordHit({
      token: b.token,
      headers: ref("a1.example"),
      ip: "7.7.7.7",
      now: at(2 * H),
    });
    if (r === "limited") limited++;
  }
  assert.equal(limited, 5);
  assert.equal((await BeaconHit.findOne({ host: "a1.example" }).lean()).hits, 61);
});

test("past 20 new hosts in a day the beacon raises one flood event and opens no more", async (t) => {
  const { b, Sighting, Event } = await setup(t);
  for (let i = 0; i < 25; i++)
    await beacon.recordHit({
      token: b.token,
      headers: ref(`f${i}.example`),
      ip: `5.5.${i}.1`,
      now: at(i * 1000),
    });
  assert.equal(await Sighting.countDocuments(), 20);
  const flood = await Event.find({ kind: "clone_beacon_flood" }).lean();
  assert.equal(flood.length, 1);
  assert.equal(flood[0].severity, "high");
  // Next UTC day the cap resets.
  await beacon.recordHit({
    token: b.token,
    headers: ref("next-day.example"),
    ip: "5.6.0.1",
    now: at(24 * H),
  });
  assert.equal(await Sighting.countDocuments(), 21);
});

test("rotating the token stops the old one; a deleted domain removes its beacon lazily", async (t) => {
  const { b, user, Beacon, Domain, Sighting } = await setup(t);
  const rotated = await beacon.rotateToken(user._id, b._id);
  assert.notEqual(rotated.token, b.token);
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("evil.example"),
      ip: "2.2.2.2",
      now: T0,
    }),
    "unknown"
  );
  await Domain.deleteOne({ _id: b.domainId });
  beacon._reset();
  assert.equal(
    await beacon.recordHit({
      token: rotated.token,
      headers: ref("evil.example"),
      ip: "2.2.2.2",
      now: T0,
    }),
    "unknown"
  );
  assert.equal(await Beacon.countDocuments(), 0);
  assert.equal(await Sighting.countDocuments(), 0);
});

test("allowHost adds the host, dismisses the beacon's sighting at critical, and later loads count as allowed", async (t) => {
  const { b, user, Sighting, BeaconHit, Event } = await setup(t);
  await beacon.recordHit({
    token: b.token,
    headers: ref("partner.example"),
    ip: "2.2.2.2",
    now: T0,
  });
  const hit = await BeaconHit.findOne({ host: "partner.example" }).lean();
  assert.equal(await beacon.allowHost(user._id, b._id, hit._id), true);
  const s = await Sighting.findOne({ lookalike: "partner.example" }).lean();
  assert.equal(s.state, "dismissed");
  assert.equal(s.dismissedAtSeverity, "critical");
  assert.equal(
    await beacon.recordHit({
      token: b.token,
      headers: ref("partner.example"),
      ip: "2.2.2.2",
      now: at(30 * H),
    }),
    "allowed"
  );
  assert.equal(await Event.countDocuments({ kind: "clone_beacon" }), 1);
  const other = await require("../src/models").User.create({
    email: "o@example.com",
    passwordHash: "x",
  });
  assert.equal(await beacon.allowHost(other._id, b._id, hit._id), false);
});

test("account deletion removes beacons and their hits", async (t) => {
  const { b, user } = await setup(t);
  await beacon.recordHit({ token: b.token, headers: ref("evil.example"), ip: "2.2.2.2", now: T0 });
  const account = require("../src/services/account");
  const owned = account._ownedModels().map((m) => m.modelName);
  assert.ok(owned.includes("Beacon") && owned.includes("BeaconHit"), owned.join(","));
  for (const M of account._ownedModels()) await M.deleteMany({ userId: user._id });
  const m = require("../src/models");
  assert.equal(await m.Beacon.countDocuments(), 0);
  assert.equal(await m.BeaconHit.countDocuments(), 0);
});
