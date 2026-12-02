"use strict";
// The source job: claims due dark web sources, runs their reader, stores the
// items and matches the new or changed ones against every watched domain.

const { createHash } = require("node:crypto");
const { env } = require("../../config");
const logger = require("../../logger");
const defaultModels = require("../../models");
const { matchItemsForAllDomains } = require("../watch/leaks");
const ransomlook = require("./readers/ransomlook");
const telegram = require("./readers/telegram");
const web = require("./readers/web");
const onion = require("./readers/onion");

const MIN = 60_000;
const CLAIM_EXPIRY_MS = 20 * MIN;
const MAX_BACKOFF_MS = 6 * 60 * MIN;
const JITTER = 0.1;

/**
 * @typedef {(source: any, deps?: any) => Promise<{ items: any[], error: string | null, status?: number }>} Reader
 */

/** @type {Record<string, Reader>} */
const READERS = {
  ransomlook: ransomlook.read,
  telegram: telegram.read,
  web: web.read,
  onion: onion.read,
};

/** @type {Record<string, number>} */
const INTERVAL_MS = {
  ransomlook: 30 * MIN,
  telegram: 30 * MIN,
  web: 60 * MIN,
  onion: 60 * MIN,
};

// Errors that come from a response or from the source's own setup. Anything
// else (timeouts, refused connections, DNS failures) means no answer at all.
const RESPONSE_ERRORS = new Set([
  "rate_limited",
  "channel_not_found",
  "no_posts",
  "bad_response",
  "robots_disallowed",
  "onion_host",
  "not_onion",
  "tor_not_configured",
  "bad_url",
  "bad_scheme",
  "private_target",
  "reader_failed",
  "no_reader",
  "store_failed",
  "match_failed",
]);

/** @param {string} error */
function statusFor(error) {
  if (RESPONSE_ERRORS.has(error) || /^(http|redirect)_\d+$/.test(error)) return "error";
  return "unreachable";
}

/** @param {string} s */
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

/**
 * Upsert the built-in RansomLook row. `enabled: false` turns the row off on every
 * boot; `enabled: true` only applies when the row is created, so after that the
 * admin's toggle wins.
 * @param {{ models?: any, enabled?: boolean }} [opts]
 */
async function ensureBuiltinSources({
  models = defaultModels,
  enabled = env.RANSOMLOOK_ENABLED,
} = {}) {
  const update = enabled
    ? {
        $set: { kind: "ransomlook", builtin: true },
        $setOnInsert: { title: "RansomLook", enabled: true },
      }
    : {
        $set: { kind: "ransomlook", builtin: true, enabled: false },
        $setOnInsert: { title: "RansomLook" },
      };
  await models.DarkwebSource.updateOne({ url: ransomlook.ENDPOINT }, update, { upsert: true });
}

/**
 * Atomically claim one due source. Only enabled sources whose kind has a
 * reader are claimed; a missing `nextReadAt` (legacy rows) counts as due, and
 * a claim older than 20 minutes is treated as abandoned.
 * @param {Date} now
 * @returns {Promise<any>} the claimed DarkwebSource document, or null
 */
function claimSource(now) {
  return defaultModels.DarkwebSource.findOneAndUpdate(
    {
      enabled: true,
      kind: { $in: Object.keys(READERS) },
      $and: [
        { $or: [{ nextReadAt: { $lte: now } }, { nextReadAt: null }] },
        {
          $or: [
            { readingSince: null },
            { readingSince: { $lt: new Date(now.getTime() - CLAIM_EXPIRY_MS) } },
          ],
        },
      ],
    },
    { $set: { readingSince: now } },
    { sort: { nextReadAt: 1 }, new: true }
  );
}

/**
 * Plan the writes for a read's items, keyed on `{ sourceUrl, pageUrl }`. Only new
 * items and items whose title or body changed get a write; repeated page URLs keep the last.
 * The upserts clear `textHash`; `hashOps` set it, and run only once the items are matched,
 * so a page whose match never finished still looks changed on the next read.
 * @returns {Promise<{ stored: number, changed: any[], ops: any[], hashOps: any[] }>} items
 *   held after the read, the new or changed ones, their upserts and their hash writes
 */
async function planItems(DarkwebPage, sourceUrl, items, now) {
  /** @type {Map<string, any>} */
  const byPage = new Map();
  for (const it of items) if (it && it.pageUrl) byPage.set(String(it.pageUrl), it);
  if (!byPage.size) return { stored: 0, changed: [], ops: [], hashOps: [] };
  const existing = await DarkwebPage.find(
    { sourceUrl, pageUrl: { $in: [...byPage.keys()] } },
    { pageUrl: 1, textHash: 1 }
  ).lean();
  const known = new Map(existing.map((p) => [p.pageUrl, p.textHash]));
  const changed = [];
  const ops = [];
  const hashOps = [];
  for (const [pageUrl, it] of byPage) {
    const title = String(it.title ?? "");
    const body = String(it.body ?? "");
    const textHash = sha256(`${title}\n${body}`);
    if (known.get(pageUrl) === textHash) continue;
    changed.push(it);
    ops.push({
      updateOne: {
        filter: { sourceUrl, pageUrl },
        update: {
          $set: {
            title,
            body,
            bodyHash: sha256(body),
            sourceKind: it.sourceKind,
            ref: it.ref,
            link: it.link ?? null,
            group: it.group ?? "",
            crawledAt: now,
            ...(it.publishedAt ? { publishedAt: new Date(it.publishedAt) } : {}),
          },
          $unset: { textHash: 1 },
        },
        upsert: true,
      },
    });
    hashOps.push({ updateOne: { filter: { sourceUrl, pageUrl }, update: { $set: { textHash } } } });
  }
  return { stored: byPage.size, changed, ops, hashOps };
}

/**
 * Run one source's reader, store its items, match the new or changed ones and
 * record the outcome on the source.
 * @param {any} source a claimed DarkwebSource document
 * @param {{ models?: any, readers?: Record<string, Reader>, now?: Date, random?: () => number,
 *   matchItems?: typeof matchItemsForAllDomains, fetchImpl?: Function, resolver?: object,
 *   buckets?: any, dispatcher?: object, robotsCache?: Map<string, any> }} [deps]
 * @returns {Promise<{ stored: number, changed: number, error: string | null }>}
 */
async function readSource(source, deps = {}) {
  const {
    models = defaultModels,
    readers = READERS,
    now = new Date(),
    random = Math.random,
    matchItems = matchItemsForAllDomains,
  } = deps;
  const { DarkwebSource, DarkwebPage } = models;
  const readerDeps = {
    fetchImpl: deps.fetchImpl,
    resolver: deps.resolver,
    buckets: deps.buckets,
    dispatcher: deps.dispatcher,
    robotsCache: deps.robotsCache,
  };
  for (const k of Object.keys(readerDeps)) if (readerDeps[k] === undefined) delete readerDeps[k];

  const reader = readers[source.kind];
  /** @type {{ items: any[], error: string | null }} */
  let result;
  if (!reader) {
    result = { items: [], error: "no_reader" };
  } else {
    try {
      result = await reader(source, readerDeps);
    } catch (err) {
      logger.error({ err, source: String(source._id) }, "darkweb reader crashed");
      result = { items: [], error: "reader_failed" };
    }
  }
  const items = Array.isArray(result?.items) ? result.items : [];
  let error = result?.error || null;

  const gone = async () => !(await DarkwebSource.exists({ _id: source._id }));
  let released = false;
  try {
    // Deleted while the read was in flight: store nothing and update nothing.
    if (await gone()) return { stored: 0, changed: 0, error };

    let changed = [];
    let stored = 0;
    if (!error) {
      let step = "store_failed";
      try {
        const plan = await planItems(DarkwebPage, source.url, items, now);
        ({ stored, changed } = plan);
        if (plan.ops.length) await DarkwebPage.bulkWrite(plan.ops, { ordered: false });
        if (await gone()) {
          await DarkwebPage.deleteMany({ sourceUrl: source.url });
          return { stored: 0, changed: 0, error };
        }
        step = "match_failed";
        if (changed.length) await matchItems(changed, { models, now });
        // Only now do the pages count as seen. If anything above failed (or the process
        // died), they keep no hash and the next read matches them again, which is safe:
        // an unchanged excerpt raises nothing.
        step = "store_failed";
        if (plan.hashOps.length) await DarkwebPage.bulkWrite(plan.hashOps, { ordered: false });
      } catch (err) {
        logger.error({ err, source: String(source._id) }, `darkweb ${step}`);
        error = step;
        stored = 0;
        changed = [];
      }
    }

    const failures = Number(source.failures) || 0;
    const interval = INTERVAL_MS[source.kind] || 60 * MIN;
    /** @type {Record<string, any>} */
    const set = { lastCrawledAt: now, readingSince: null };
    let delay;
    if (!error) {
      Object.assign(set, { lastStatus: "ok", lastItems: stored, lastError: null, failures: 0 });
      delay = interval;
    } else if (error === "tor_not_configured") {
      // Nothing the source did wrong: no back-off, the next read is at the normal interval.
      Object.assign(set, { lastStatus: "error", lastError: error, lastErrorAt: now });
      delay = interval;
    } else {
      const next = failures + 1;
      Object.assign(set, {
        lastStatus: statusFor(error),
        lastError: error,
        lastErrorAt: now,
        failures: next,
      });
      delay = Math.min(interval * 2 ** next, MAX_BACKOFF_MS);
    }
    set.nextReadAt = new Date(now.getTime() + delay + Math.floor(delay * JITTER * random()));
    await DarkwebSource.updateOne({ _id: source._id }, { $set: set });
    released = true;

    if (await gone()) {
      await DarkwebPage.deleteMany({ sourceUrl: source.url });
      return { stored: 0, changed: 0, error };
    }
    return { stored, changed: changed.length, error };
  } finally {
    // Never hold the claim for 20 minutes because of a failure above.
    if (!released) {
      await DarkwebSource.updateOne({ _id: source._id }, { $set: { readingSince: null } }).catch(
        (err) => logger.error({ err }, "darkweb claim release failed")
      );
    }
  }
}

/**
 * In-process scheduler: every `intervalMs` it claims up to `concurrency`
 * sources (minus those still running) and reads each.
 * @param {{ deps?: object, intervalMs?: number, concurrency?: number, now?: () => Date }} [opts]
 */
function createSourceScheduler({
  deps = {},
  intervalMs = 2 * MIN,
  concurrency = 2,
  now = () => new Date(),
} = {}) {
  const running = new Set();
  let timer = null;

  async function tick() {
    let started = 0;
    while (running.size < concurrency) {
      const source = await claimSource(now());
      if (!source) break;
      const job = readSource(source, { ...deps, now: now() })
        .catch((err) => logger.error({ err, source: String(source._id) }, "source read crashed"))
        .finally(() => running.delete(job));
      running.add(job);
      started += 1;
    }
    return started;
  }

  function start() {
    if (timer) return;
    timer = setInterval(
      () => tick().catch((err) => logger.error({ err }, "source scheduler tick failed")),
      intervalMs
    );
    timer.unref();
    tick().catch((err) => logger.error({ err }, "source scheduler tick failed"));
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    await Promise.allSettled([...running]);
  }

  return { start, stop, tick };
}

module.exports = {
  READERS,
  INTERVAL_MS,
  CLAIM_EXPIRY_MS,
  ensureBuiltinSources,
  claimSource,
  readSource,
  createSourceScheduler,
};
