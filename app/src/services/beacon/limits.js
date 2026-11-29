// In-memory limits for the public beacon endpoint. One process, so Maps are enough.
// Unlike middleware/rate-limit.js these sweep expired keys, because the endpoint is public
// and a spray of addresses must not grow memory without bound.

const DEFAULT_SWEEP = 10_000;

/**
 * Fixed-window counter: hit(key) is true while the key is under `max` in this window.
 * @param {{ windowMs: number, max: number, now?: () => number, sweepAt?: number }} opts
 */
function windowCounter({ windowMs, max, now = Date.now, sweepAt = DEFAULT_SWEEP }) {
  /** @type {Map<string, { count: number, resetAt: number }>} */
  const buckets = new Map();
  function sweep(t) {
    for (const [k, b] of buckets) if (b.resetAt <= t) buckets.delete(k);
  }
  return {
    hit(key) {
      const t = now();
      let b = buckets.get(key);
      if (!b || b.resetAt <= t) {
        if (!b && buckets.size >= sweepAt) sweep(t);
        b = { count: 0, resetAt: t + windowMs };
        buckets.set(key, b);
      }
      b.count += 1;
      return b.count <= max;
    },
    size: () => buckets.size,
    reset: () => buckets.clear(),
  };
}

/**
 * Distinct values per key per window: add(key, value) is false once a key has seen
 * `max` other values in this window. A value already seen is always accepted.
 * @param {{ windowMs: number, max: number, now?: () => number, sweepAt?: number }} opts
 */
function distinctCounter({ windowMs, max, now = Date.now, sweepAt = DEFAULT_SWEEP }) {
  /** @type {Map<string, { values: Set<string>, resetAt: number }>} */
  const buckets = new Map();
  return {
    add(key, value) {
      const t = now();
      let b = buckets.get(key);
      if (!b || b.resetAt <= t) {
        if (!b && buckets.size >= sweepAt)
          for (const [k, old] of buckets) if (old.resetAt <= t) buckets.delete(k);
        b = { values: new Set(), resetAt: t + windowMs };
        buckets.set(key, b);
      }
      if (b.values.has(value)) return true;
      if (b.values.size >= max) return false;
      b.values.add(value);
      return true;
    },
    reset: () => buckets.clear(),
  };
}

module.exports = { windowCounter, distinctCounter };
