const logger = require("../../logger");
const { Domain, Sighting } = require("../../models");
const BlockEntry = require("../../models/blockEntry");
const BlockConfig = require("../../models/blockConfig");
const guards = require("./guards");
const { audit } = require("./audit");
const { close, protectedLists, enforceGuards, LIVE } = require("./service");
const { indicatorFor } = require("./defender");
const blockingConfig = require("./config");

const MINUTE = 60_000;
const RETRY_MS = 15 * MINUTE;

/** Past the back-off since the last failed attempt (or never failed). */
const due = (d, now) =>
  !d?.error || !d.lastAttemptAt || d.lastAttemptAt.getTime() <= now.getTime() - RETRY_MS;

async function sightingOpen(entry) {
  const s = await Sighting.findById(entry.sightingId).select("state").lean();
  return Boolean(s && s.state === "open");
}

/** Move pending entries whose warning period is over to active, re-checking every guard. */
async function activateDue(now) {
  const pending = await BlockEntry.find({ status: "pending", activateAt: { $lte: now } }).sort({
    _id: 1,
  });
  const lists = new Map();
  for (const e of pending) {
    const key = String(e.userId);
    if (!lists.has(key)) lists.set(key, await protectedLists(e.userId));
    if (e.expiresAt <= now) {
      await close(e, "expired", "system", "expire", now);
      continue;
    }
    if (!(await sightingOpen(e))) {
      await close(e, "sighting_closed", "system", "sighting_closed", now);
      continue;
    }
    const check = guards.checkHost(e.host, lists.get(key));
    if (!check.ok) {
      await close(e, `guard:${check.reason}`, "system", "guard_remove", now, {
        reason: check.reason,
      });
      continue;
    }
    e.status = "active";
    e.activatedAt = now;
    await e.save();
    await audit(e.userId, {
      entryId: e._id,
      actor: "system",
      action: "activate",
      host: e.host,
      at: now,
    });
  }
}

const needsPush = (e) =>
  !e.defender?.domainIndicatorId ||
  (e.url && !e.defender?.urlIndicatorId) ||
  e.defender?.pushedExpiresAt?.getTime() !== e.expiresAt.getTime();

async function recordError(e, cfg, err, now) {
  const code = err?.code || "error";
  const changed = e.defender?.error !== code;
  e.set("defender.error", code);
  e.set("defender.lastAttemptAt", now);
  await e.save();
  await BlockConfig.updateOne({ _id: cfg._id }, { $set: { "defender.lastError": code } });
  if (changed) {
    await audit(e.userId, {
      entryId: e._id,
      actor: "system",
      action: "defender_error",
      host: e.host,
      detail: { code, message: String(err?.message || "").slice(0, 200) },
      at: now,
    });
  }
  if (code !== "cap_reached") logger.warn({ code, entry: String(e._id) }, "defender push failed");
}

/** Push active entries of one account to its Defender tenant. Stops on a rate limit. */
async function pushAccount(cfg, client, now, maxIndicators) {
  const tenantId = cfg.defender.tenantId;
  const active = await BlockEntry.find({ userId: cfg.userId, status: "active" }).sort({ _id: 1 });
  const lists = await protectedLists(cfg.userId);
  let held = active.filter((e) => e.defender?.domainIndicatorId).length;
  for (const e of active) {
    if (!needsPush(e) || !due(e.defender, now)) continue;
    const check = guards.checkHost(e.host, lists);
    if (!check.ok) {
      // Became a watched or partner domain since activation: close it instead of pushing.
      await close(e, `guard:${check.reason}`, "system", "guard_remove", now, {
        reason: check.reason,
      });
      continue;
    }
    if (!e.defender?.domainIndicatorId && held >= maxIndicators) {
      if (e.defender?.error !== "cap_reached")
        await recordError(e, cfg, { code: "cap_reached", message: `cap ${maxIndicators}` }, now);
      continue;
    }
    const domain = await Domain.findById(e.domainId).select("name").lean();
    const name = domain?.name || "your domain";
    try {
      const d = await client.submit(tenantId, indicatorFor(e, "domain", name));
      if (!e.defender?.domainIndicatorId) held += 1;
      e.set("defender.domainIndicatorId", d.id);
      e.set("defender.tenantId", tenantId);
      if (e.url) {
        const u = await client.submit(tenantId, indicatorFor(e, "url", name));
        e.set("defender.urlIndicatorId", u.id);
      }
      e.set("defender.pushedAt", now);
      e.set("defender.pushedExpiresAt", e.expiresAt);
      e.set("defender.lastAttemptAt", now);
      e.set("defender.error", undefined);
      await e.save();
      await BlockConfig.updateOne({ _id: cfg._id }, { $unset: { "defender.lastError": 1 } });
      await audit(e.userId, {
        entryId: e._id,
        actor: "system",
        action: "defender_push",
        host: e.host,
        detail: {
          domainIndicatorId: e.defender.domainIndicatorId,
          urlIndicatorId: e.defender.urlIndicatorId,
          expiresAt: e.expiresAt,
        },
        at: now,
      });
    } catch (err) {
      await recordError(e, cfg, err, now);
      if (err?.code === "rate_limited") return;
    }
  }
}

/**
 * Delete the Defender indicators of removed entries. Runs whether or not pushes are still on.
 * @returns {Promise<number>} indicators deleted
 */
async function deleteRemoved(client, now) {
  const rows = await BlockEntry.find({
    status: "removed",
    "defender.deletedAt": { $exists: false },
    $or: [
      { "defender.domainIndicatorId": { $exists: true } },
      { "defender.urlIndicatorId": { $exists: true } },
    ],
  }).sort({ _id: 1 });
  let deleted = 0;
  const stopped = new Set();
  for (const e of rows) {
    if (!due(e.defender, now) || stopped.has(String(e.userId))) continue;
    const cfg = await BlockConfig.findOne({ userId: e.userId });
    // The tenant it was pushed to, even if the account has changed tenant since.
    const tenantId = e.defender?.tenantId || cfg?.defender?.tenantId;
    if (!tenantId) continue;
    try {
      const ids = [e.defender.domainIndicatorId, e.defender.urlIndicatorId].filter(Boolean);
      for (const id of ids) await client.remove(tenantId, id);
      deleted += ids.length;
      e.set("defender.deletedAt", now);
      e.set("defender.error", undefined);
      await e.save();
      await audit(e.userId, {
        entryId: e._id,
        actor: "system",
        action: "defender_delete",
        host: e.host,
        detail: { ids },
        at: now,
      });
    } catch (err) {
      await recordError(e, cfg, err, now);
      if (err?.code === "rate_limited") stopped.add(String(e.userId));
    }
  }
  return deleted;
}

/** Default client from BLOCK_MDE_* (null when the operator has not set up the Entra app). */
function defaultClient() {
  const c = blockingConfig.get();
  if (!c.BLOCK_MDE_CLIENT_ID || !c.BLOCK_MDE_CLIENT_SECRET) return null;
  const { createDefenderClient } = require("./defender");
  return createDefenderClient({
    clientId: c.BLOCK_MDE_CLIENT_ID,
    clientSecret: c.BLOCK_MDE_CLIENT_SECRET,
  });
}

/**
 * Every few minutes: activate due entries, push to Defender, delete indicators of removed ones.
 * @param {{ now?: Date, client?: any, maxIndicators?: number }} [opts]
 */
async function runTick({ now = new Date(), client, maxIndicators } = {}) {
  await activateDue(now);
  const c = client === undefined ? defaultClient() : client;
  if (!c) return;
  const max = maxIndicators ?? blockingConfig.get().BLOCK_MDE_MAX;
  const accounts = await BlockConfig.find({
    "defender.enabled": true,
    "defender.tenantId": { $exists: true },
  });
  for (const cfg of accounts) await pushAccount(cfg, c, now, max);
  await deleteRemoved(c, now);
}

/**
 * Nightly: expire, close entries whose sighting closed or that fail a guard, delete indicators.
 * @param {{ now?: Date, client?: any }} [opts]
 * @returns {Promise<{ expired: number, closed: number, guarded: number, deleted: number }>}
 */
async function runCleanup({ now = new Date(), client } = {}) {
  const r = { expired: 0, closed: 0, guarded: 0, deleted: 0 };
  for (const e of await BlockEntry.find({ status: { $in: LIVE }, expiresAt: { $lte: now } })) {
    await close(e, "expired", "system", "expire", now);
    r.expired += 1;
  }
  for (const e of await BlockEntry.find({ status: { $in: LIVE } })) {
    if (!(await sightingOpen(e))) {
      await close(e, "sighting_closed", "system", "sighting_closed", now);
      r.closed += 1;
    }
  }
  const users = await BlockEntry.distinct("userId", { status: { $in: LIVE } });
  for (const userId of users) r.guarded += await enforceGuards(userId, { now });
  const c = client === undefined ? defaultClient() : client;
  if (c) r.deleted = await deleteRemoved(c, now);
  return r;
}

const dayKey = (d) => d.toISOString().slice(0, 10);

/**
 * In-process timer: cleanup at start and once per UTC day from `cleanupHourUtc`, a tick every
 * `tickMs`. One step at a time; a slow step makes the next timer fire a no-op.
 * @param {{ tickMs?: number, cleanupHourUtc?: number, now?: () => Date, client?: any, tick?: (o: any) => Promise<any>, cleanup?: (o: any) => Promise<any> }} [opts]
 */
function createBlockScheduler({
  tickMs = 5 * MINUTE,
  cleanupHourUtc = 3,
  now = () => new Date(),
  client,
  tick = (opts) => runTick(opts),
  cleanup = (opts) => runCleanup(opts),
} = {}) {
  let timer = null;
  let lastCleanupDay = null;
  let running = null;

  async function step() {
    if (running) return running;
    running = (async () => {
      const t = now();
      if (
        lastCleanupDay === null ||
        (dayKey(t) !== lastCleanupDay && t.getUTCHours() >= cleanupHourUtc)
      ) {
        lastCleanupDay = dayKey(t);
        await cleanup({ now: t, client });
      }
      await tick({ now: t, client });
    })()
      .catch((err) => logger.error({ err }, "blocking step failed"))
      .finally(() => {
        running = null;
      });
    return running;
  }

  function start() {
    if (timer) return;
    timer = setInterval(step, tickMs);
    timer.unref();
    step();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (running) await running;
  }

  return { start, stop, step };
}

module.exports = { runTick, runCleanup, createBlockScheduler, RETRY_MS };
