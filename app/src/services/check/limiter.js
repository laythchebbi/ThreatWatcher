// Fixed-window counters for the public check page. Separate from middleware/rate-limit.js so the
// page can answer a 429 in the visitor's language instead of JSON.
const buckets = new Map();
const PRUNE_AT = 10000;

/**
 * Count one hit on `key`; false once the window holds more than `max`.
 * @param {string} key @param {number} max @param {number} windowMs @param {number} [now]
 */
function hit(key, max, windowMs, now = Date.now()) {
  if (buckets.size > PRUNE_AT) {
    for (const [k, b] of buckets) if (b.resetAt <= now) buckets.delete(k);
  }
  let b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    b = { count: 0, resetAt: now + windowMs };
    buckets.set(key, b);
  }
  b.count += 1;
  return b.count <= max;
}

const MIN = 60 * 1000;
const LIMITS = {
  view: { max: 120, windowMs: 10 * MIN },
  lookupIp: { max: 30, windowMs: 10 * MIN },
  lookupPage: { max: 1000, windowMs: 60 * MIN },
  reportIp: { max: 5, windowMs: 60 * MIN },
  reportPage: { max: 200, windowMs: 24 * 60 * MIN },
};

/** @param {keyof typeof LIMITS} name @param {string} who */
function allow(name, who, now = Date.now()) {
  const l = LIMITS[name];
  return hit(`check:${name}:${who}`, l.max, l.windowMs, now);
}

module.exports = { hit, allow, LIMITS, _reset: () => buckets.clear() };
