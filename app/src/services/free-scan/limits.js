// Abuse controls for the public scan (spec 2026-11-29-free-scan-design.md). In memory, like
// middleware/rate-limit.js: the app is one process (v2 spec 7.2).

const HOUR = 60 * 60 * 1000;

const LIMITS = {
  scanPerIp: 10, // scan requests per IP per hour, cache hits included
  freshPerIp: 3, // scans that do outbound lookups, per IP per hour
  freshGlobal: 30, // scans that do outbound lookups, whole app per hour
  concurrency: 2, // scans running at once
  queueMax: 10, // scans waiting or running
  claimPerIp: 10,
  checkPerIp: 30,
  pdfPerIp: 30,
  maxCandidates: 300,
  maxPages: 20,
  pageConcurrency: 4,
  dnsConcurrency: 20,
  deadlineMs: 90_000,
  cacheMs: 24 * HOUR,
  failedCacheMs: 10 * 60 * 1000,
  claimMs: 2 * 24 * HOUR,
  verifiedMs: 7 * 24 * HOUR,
  claimsPerSession: 5,
};

/**
 * Fixed window counter. `hit` counts and answers whether the key is still under `max`;
 * `peek` answers without counting.
 * @param {{ windowMs: number, max: number, now?: () => number }} opts
 */
function createWindow({ windowMs, max, now = Date.now }) {
  const buckets = new Map();
  const current = (key) => {
    const t = now();
    let b = buckets.get(key);
    if (!b || b.resetAt <= t) {
      b = { count: 0, resetAt: t + windowMs };
      buckets.set(key, b);
    }
    // Drop expired keys now and then so a flood of IPs cannot grow the map for ever.
    if (buckets.size > 10_000) {
      for (const [k, v] of buckets) if (v.resetAt <= t) buckets.delete(k);
    }
    return b;
  };
  return {
    hit(key) {
      const b = current(key);
      b.count += 1;
      return b.count <= max;
    },
    peek(key) {
      return current(key).count < max;
    },
    reset() {
      buckets.clear();
    },
  };
}

/**
 * Bounded job queue: at most `concurrency` running and `max` waiting or running.
 * @param {{ concurrency: number, max: number }} opts
 */
function createQueue({ concurrency, max }) {
  const waiting = [];
  let running = 0;
  let idle = [];
  const settle = () => {
    if (running === 0 && waiting.length === 0) {
      const fns = idle;
      idle = [];
      fns.forEach((fn) => fn());
    }
  };
  const pump = () => {
    while (running < concurrency && waiting.length) {
      const job = waiting.shift();
      running += 1;
      Promise.resolve()
        .then(job)
        .catch(() => {})
        .finally(() => {
          running -= 1;
          pump();
          settle();
        });
    }
  };
  return {
    /** @param {() => Promise<unknown>} job @returns {boolean} false when full */
    push(job) {
      if (running + waiting.length >= max) return false;
      waiting.push(job);
      setImmediate(pump);
      return true;
    },
    size: () => running + waiting.length,
    /** Resolves once nothing runs or waits. */
    drain() {
      return new Promise((resolve) => {
        idle.push(resolve);
        setImmediate(settle);
      });
    },
  };
}

const windows = {
  scanIp: createWindow({ windowMs: HOUR, max: LIMITS.scanPerIp }),
  freshIp: createWindow({ windowMs: HOUR, max: LIMITS.freshPerIp }),
  freshGlobal: createWindow({ windowMs: HOUR, max: LIMITS.freshGlobal }),
  claimIp: createWindow({ windowMs: HOUR, max: LIMITS.claimPerIp }),
  checkIp: createWindow({ windowMs: HOUR, max: LIMITS.checkPerIp }),
  pdfIp: createWindow({ windowMs: HOUR, max: LIMITS.pdfPerIp }),
};
const queue = createQueue({ concurrency: LIMITS.concurrency, max: LIMITS.queueMax });

function resetAll() {
  Object.values(windows).forEach((w) => w.reset());
}

module.exports = { LIMITS, createWindow, createQueue, windows, queue, resetAll };
