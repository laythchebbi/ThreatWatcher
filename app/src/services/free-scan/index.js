const dnsPromises = require("node:dns/promises");
// Page fetches attach an undici 8 pool; Node 22's built-in fetch rejects it, so default to undici's.
const { fetch: undiciFetch } = require("undici");
const mlBridge = require("../ml-bridge");
const FreeScan = require("../../models/freeScan");
const { assertPublic } = require("./domain");
const { executeScan } = require("./scan");
const { LIMITS, windows, queue } = require("./limits");

// A queued or running row older than this was lost to a restart (the queue is in memory).
const STALE_MS = 15 * 60 * 1000;

const deps = {
  worker: { permute: (d) => mlBridge.permute(d) },
  resolver: dnsPromises,
  fetchImpl: undiciFetch,
  now: () => new Date(),
};

/** Tests swap the outside world. Returns a function that puts it back. */
function setDeps(overrides) {
  const before = { ...deps };
  Object.assign(deps, overrides);
  return () => Object.assign(deps, before);
}

const isStale = (doc, at) =>
  (doc.status === "queued" || doc.status === "running") &&
  at.getTime() - new Date(doc.requestedAt).getTime() > STALE_MS;

/**
 * The cached scan for a domain, or null when there is none (or it expired and the TTL
 * sweep has not run yet).
 */
async function getScan(name) {
  const at = deps.now();
  const doc = await FreeScan.findOne({ domain: name }).lean();
  if (!doc || new Date(doc.expiresAt).getTime() <= at.getTime()) return null;
  if (isStale(doc, at)) return { ...doc, status: "failed", error: "interrupted" };
  return doc;
}

/**
 * Serve from cache or queue a fresh scan, applying every limit in the spec. `name` has been
 * through normalise().
 * @param {string} name
 * @param {string} ip
 * @returns {Promise<{ scan: any, cached: boolean } | { error: string, status: number }>}
 */
async function requestScan(name, ip) {
  if (!windows.scanIp.hit(ip)) return { error: "rate_ip", status: 429 };
  const cached = await getScan(name);
  // A failed scan stays cached for 10 minutes too; only a row lost to a restart reruns.
  if (cached && cached.error !== "interrupted") return { scan: cached, cached: true };

  const pub = await assertPublic(name, { resolver: deps.resolver });
  if ("error" in pub) return { error: pub.error, status: 400 };
  if (queue.size() >= LIMITS.queueMax) return { error: "busy", status: 503 };
  if (!windows.freshIp.peek(ip)) return { error: "rate_ip", status: 429 };
  if (!windows.freshGlobal.peek("all")) return { error: "rate_global", status: 429 };
  windows.freshIp.hit(ip);
  windows.freshGlobal.hit("all");

  const at = deps.now();
  const scan = await FreeScan.findOneAndUpdate(
    { domain: name },
    {
      $set: {
        status: "queued",
        requestedAt: at,
        expiresAt: new Date(at.getTime() + LIMITS.cacheMs),
        details: [],
      },
      $unset: { error: 1, counts: 1, posture: 1, startedAt: 1, finishedAt: 1 },
    },
    { upsert: true, new: true, lean: true }
  );
  queue.push(() => executeScan(name, { ...deps }));
  return { scan, cached: false };
}

module.exports = { getScan, requestScan, setDeps, deps };
