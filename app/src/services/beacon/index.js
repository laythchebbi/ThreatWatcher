// Clone beacon: tokens, allowed hosts and the recording of every load
// (spec docs/superpowers/specs/2026-11-29-clone-beacon-design.md).
const crypto = require("node:crypto");
const { Beacon, BeaconHit, Domain, Sighting, Event } = require("../../models");
const { scoreDomains } = require("../similarity");
const { compare } = require("../watch/severity");
const { sourceHost, sourceOrigin, classify, defaultAllowed } = require("./classify");
const { windowCounter, distinctCounter } = require("./limits");
const logger = require("../../logger");

const TOKEN_RE = /^[A-Za-z0-9_-]{32}$/;
const CACHE_MS = 30_000;
const CACHE_MAX = 5_000;
const FLUSH_MS = 10_000;
const REPEAT_MS = 24 * 3600_000;
const NEW_HOSTS_PER_DAY = 20;

const LIMITS = {
  perIp: { windowMs: 60_000, max: 60 },
  newHostsPerIp: { windowMs: 3600_000, max: 3 },
  foreignPerBeacon: { windowMs: 60_000, max: 600 },
};

/** @type {{ now: Date }} the clock the limiters read; recordHit sets it per call. */
const clock = { now: new Date() };
const tick = () => clock.now.getTime();
const perIp = windowCounter({ ...LIMITS.perIp, now: tick });
const newHostsPerIp = distinctCounter({ ...LIMITS.newHostsPerIp, now: tick });
const foreignPerBeacon = windowCounter({ ...LIMITS.foreignPerBeacon, now: tick });

/** token -> { beacon (lean, with domainName) | null, until } */
const cache = new Map();
/** beaconId -> pending counter increments and the last write time */
const pending = new Map();

const newToken = () => crypto.randomBytes(24).toString("base64url");
const isToken = (t) => TOKEN_RE.test(String(t || ""));

function forget(token) {
  if (token) cache.delete(token);
}

/** Create the beacon for a domain, or return the existing one. */
async function createBeacon(userId, domain) {
  const existing = await Beacon.findOne({ domainId: domain._id, userId });
  if (existing) return existing;
  try {
    return await Beacon.create({
      userId,
      domainId: domain._id,
      token: newToken(),
      allowedHosts: defaultAllowed(domain.name),
    });
  } catch (err) {
    if (/** @type {any} */ (err).code === 11000) return Beacon.findOne({ domainId: domain._id });
    throw err;
  }
}

async function rotateToken(userId, beaconId) {
  const b = await Beacon.findOne({ _id: beaconId, userId });
  if (!b) return null;
  forget(b.token);
  b.token = newToken();
  b.rotatedAt = new Date();
  await b.save();
  return b;
}

async function setAllowed(userId, beaconId, hosts) {
  const b = await Beacon.findOneAndUpdate(
    { _id: beaconId, userId },
    { $set: { allowedHosts: hosts } },
    { new: true }
  );
  if (b) forget(b.token);
  return b;
}

/** "Allow this host": add it to the list and dismiss the sighting the beacon opened. */
async function allowHost(userId, beaconId, hitId) {
  const hit = await BeaconHit.findOne({ _id: hitId, beaconId, userId });
  if (!hit) return false;
  const b = await Beacon.findOneAndUpdate(
    { _id: beaconId, userId },
    { $addToSet: { allowedHosts: hit.host } },
    { new: true }
  );
  if (!b) return false;
  forget(b.token);
  if (hit.createdSighting && hit.sightingId) {
    await Sighting.updateOne(
      { _id: hit.sightingId, userId },
      { $set: { state: "dismissed", dismissedAtSeverity: "critical" } }
    );
  }
  return true;
}

/** Look a token up, 30 s cache. A beacon whose domain is gone is deleted here. */
async function findByToken(token, now) {
  const c = cache.get(token);
  if (c && c.until > now.getTime()) return c.beacon;
  /** @type {any} */
  let beacon = await Beacon.findOne({ token }).lean();
  if (beacon) {
    const domain = await Domain.findById(beacon.domainId, { name: 1 }).lean();
    if (!domain) {
      await BeaconHit.deleteMany({ beaconId: beacon._id });
      await Beacon.deleteOne({ _id: beacon._id });
      beacon = null;
    } else beacon = { ...beacon, domainName: domain.name };
  }
  if (cache.size >= CACHE_MAX) cache.clear();
  cache.set(token, { beacon, until: now.getTime() + CACHE_MS });
  return beacon;
}

const STAT = { allowed: "allowed", none: "noReferrer", local: "local", benign: "benign" };
const LAST = { allowed: "lastAllowedAt", none: "lastNoReferrerAt" };

/** Count a non-foreign load; written at most every 10 s per beacon. */
async function countQuiet(beaconId, kind, now) {
  const key = String(beaconId);
  let p = pending.get(key);
  if (!p) {
    p = { inc: {}, set: {}, writtenAt: 0 };
    pending.set(key, p);
  }
  const field = `stats.${STAT[kind]}`;
  p.inc[field] = (p.inc[field] || 0) + 1;
  if (LAST[kind]) p.set[`stats.${LAST[kind]}`] = now;
  if (now.getTime() - p.writtenAt >= FLUSH_MS) await writePending(key, p, now);
}

async function writePending(key, p, now) {
  if (!Object.keys(p.inc).length) return;
  const update = { $inc: p.inc, ...(Object.keys(p.set).length ? { $set: p.set } : {}) };
  p.inc = {};
  p.set = {};
  p.writtenAt = now.getTime();
  await Beacon.updateOne({ _id: key }, update);
}

/** Write every pending counter (tests, and a clean shutdown). */
async function flushAllowed(now = new Date()) {
  for (const [key, p] of pending) await writePending(key, p, now);
}

/** Reserve one of today's new-host slots; on the first refusal of the day, raise the flood event. */
async function reserveNewHost(beacon, now) {
  const day = now.toISOString().slice(0, 10);
  const inc = await Beacon.findOneAndUpdate(
    { _id: beacon._id, "newHosts.day": day, "newHosts.count": { $lt: NEW_HOSTS_PER_DAY } },
    { $inc: { "newHosts.count": 1 } }
  );
  if (inc) return true;
  const reset = await Beacon.findOneAndUpdate(
    { _id: beacon._id, "newHosts.day": { $ne: day } },
    { $set: { "newHosts.day": day, "newHosts.count": 1 } }
  );
  if (reset) return true;
  const flood = await Beacon.findOneAndUpdate(
    { _id: beacon._id, "newHosts.floodDay": { $ne: day } },
    { $set: { "newHosts.floodDay": day } }
  );
  if (flood) {
    await Event.create({
      userId: beacon.userId,
      domainId: beacon.domainId,
      kind: "clone_beacon_flood",
      severity: "high",
      at: now,
      payload: { day, cap: NEW_HOSTS_PER_DAY, beaconId: beacon._id },
    });
    logger.warn({ beaconId: String(beacon._id) }, "clone beacon: daily new-host cap reached");
  }
  return false;
}

/**
 * Open or raise the sighting for a foreign host.
 * @returns {Promise<{ sighting: any, created: boolean, alert: boolean }>}
 */
async function openSighting(beacon, host, now) {
  let sighting = await Sighting.findOne({ domainId: beacon.domainId, lookalike: host });
  if (!sighting) {
    const similarity = scoreDomains(beacon.domainName, [host], 0)[0]?.similarity;
    try {
      sighting = await Sighting.create({
        userId: beacon.userId,
        domainId: beacon.domainId,
        lookalike: host,
        firstSeenAt: now,
        lastSeenAt: now,
        severity: "critical",
        state: "open",
        ...(typeof similarity === "number" ? { similarity } : {}),
      });
      return { sighting, created: true, alert: true };
    } catch (err) {
      if (/** @type {any} */ (err).code !== 11000) throw err;
      sighting = await Sighting.findOne({ domainId: beacon.domainId, lookalike: host });
    }
  }
  return { sighting, created: false, alert: await raise(sighting, now) };
}

/** Apply the triage rules to an existing sighting; true when an event should go out. */
async function raise(sighting, now) {
  if (!sighting || sighting.state === "ignored") return false;
  if (
    sighting.state === "dismissed" &&
    compare("critical", sighting.dismissedAtSeverity || "low") <= 0
  )
    return false;
  sighting.state = "open";
  sighting.severity = "critical";
  sighting.lastSeenAt = now;
  await sighting.save();
  return true;
}

function alertEvent(beacon, hit, sighting, now, extra) {
  return Event.create({
    userId: beacon.userId,
    domainId: beacon.domainId,
    sightingId: sighting?._id,
    kind: "clone_beacon",
    severity: "critical",
    at: now,
    payload: {
      lookalike: hit.host,
      referrer: hit.lastReferrer,
      beaconId: beacon._id,
      browser: hit.browserHits > 0,
      ...extra,
    },
  });
}

/**
 * Record one beacon load. Never throws for bad input; the route serves the same asset
 * whatever this returns.
 * @param {{ token: string, headers: Record<string, any>, ip: string, now?: Date }} input
 * @returns {Promise<"unknown"|"limited"|"allowed"|"local"|"benign"|"none"|"invalid"|"foreign">}
 */
async function recordHit({ token, headers, ip, now = new Date() }) {
  clock.now = now;
  if (!isToken(token)) return "unknown";
  const beacon = await findByToken(token, now);
  if (!beacon) return "unknown";
  if (!perIp.hit(`ip:${ip}`)) return "limited";

  const host = sourceHost(headers);
  const kind = classify(host, beacon.allowedHosts || []);
  if (kind === "invalid") return kind;
  if (kind !== "foreign") {
    await countQuiet(beacon._id, kind, now);
    return kind;
  }
  if (!foreignPerBeacon.hit(String(beacon._id))) return "limited";

  const origin = sourceOrigin(headers);
  const browser = Boolean(headers["sec-fetch-dest"]);
  const counted = {
    $inc: { hits: 1, browserHits: browser ? 1 : 0 },
    $set: { lastSeenAt: now, ...(origin ? { lastReferrer: origin } : {}) },
  };

  let hit = await BeaconHit.findOneAndUpdate({ beaconId: beacon._id, host }, counted, {
    new: true,
  });
  if (!hit) {
    if (!newHostsPerIp.add(`ip:${ip}`, `${beacon._id}:${host}`)) return "limited";
    if (!(await reserveNewHost(beacon, now))) return "limited";
    try {
      hit = await BeaconHit.create({
        userId: beacon.userId,
        beaconId: beacon._id,
        domainId: beacon.domainId,
        host,
        firstSeenAt: now,
        lastSeenAt: now,
        hits: 1,
        browserHits: browser ? 1 : 0,
        lastReferrer: origin || undefined,
        lastAlertAt: now,
        hitsAtLastAlert: 1,
      });
    } catch (err) {
      if (/** @type {any} */ (err).code !== 11000) throw err;
      hit = await BeaconHit.findOneAndUpdate({ beaconId: beacon._id, host }, counted, {
        new: true,
      });
      await bumpForeign(beacon, now);
      return "foreign";
    }
    const { sighting, created, alert } = await openSighting(beacon, host, now);
    await BeaconHit.updateOne(
      { _id: hit._id },
      { $set: { sightingId: sighting?._id, createdSighting: created } }
    );
    if (alert) await alertEvent(beacon, hit, sighting, now, { hits: 1 });
    await bumpForeign(beacon, now);
    return "foreign";
  }

  // A known host: one repeat alert per 24 h while it keeps loading the beacon.
  const due = await BeaconHit.findOneAndUpdate(
    {
      _id: hit._id,
      $or: [{ lastAlertAt: { $lte: new Date(now.getTime() - REPEAT_MS) } }, { lastAlertAt: null }],
    },
    { $set: { lastAlertAt: now, hitsAtLastAlert: hit.hits } }
  );
  if (due) {
    const sighting = hit.sightingId ? await Sighting.findById(hit.sightingId) : null;
    if (await raise(sighting, now))
      await alertEvent(beacon, hit, sighting, now, {
        hits: hit.hits - (due.hitsAtLastAlert || 0),
        repeat: true,
      });
  }
  await bumpForeign(beacon, now);
  return "foreign";
}

function bumpForeign(beacon, now) {
  return Beacon.updateOne(
    { _id: beacon._id },
    { $inc: { "stats.foreign": 1 }, $set: { "stats.lastForeignAt": now } }
  );
}

/** Tests only: clear caches, pending counters and limits. */
function _reset() {
  cache.clear();
  pending.clear();
  perIp.reset();
  newHostsPerIp.reset();
  foreignPerBeacon.reset();
}

module.exports = {
  createBeacon,
  rotateToken,
  setAllowed,
  allowHost,
  findByToken,
  recordHit,
  flushAllowed,
  isToken,
  LIMITS,
  NEW_HOSTS_PER_DAY,
  _reset,
};
