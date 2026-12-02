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
// Errors that make every further call for the tenant pointless until something changes.
const STOP_TENANT = new Set([
  "rate_limited",
  "token_failed",
  "unauthorized",
  "forbidden",
  "not_configured",
  "bad_tenant",
]);

/** Past the back-off since the last failed attempt (or never failed). */
const due = (d, now) =>
  !d?.error || !d.lastAttemptAt || d.lastAttemptAt.getTime() <= now.getTime() - RETRY_MS;

/** Ids of the given entries' sightings that still exist and are open. */
async function openSightingIds(entries) {
  const ids = [...new Set(entries.map((e) => String(e.sightingId)))];
  if (!ids.length) return new Set();
  const open = await Sighting.find({ _id: { $in: ids }, state: "open" })
    .select("_id")
    .lean();
  return new Set(open.map((s) => String(s._id)));
}

/**
 * Close live entries whose sighting was dismissed, ignored or deleted. Runs every tick, so a
 * dismissal lifts the block within minutes, not at the nightly cleanup.
 * @returns {Promise<number>}
 */
async function closeClosedSightings(now) {
  const live = await BlockEntry.find({ status: { $in: LIVE } });
  const open = await openSightingIds(live);
  let n = 0;
  for (const e of live) {
    if (open.has(String(e.sightingId))) continue;
    if (await close(e, "sighting_closed", "system", "sighting_closed", now)) n += 1;
  }
  return n;
}

/** Move pending entries whose warning period is over to active, re-checking every guard. */
async function activateDue(now) {
  const pending = await BlockEntry.find({ status: "pending", activateAt: { $lte: now } }).sort({
    _id: 1,
  });
  const open = await openSightingIds(pending);
  const lists = new Map();
  for (const e of pending) {
    const key = String(e.userId);
    if (!lists.has(key)) lists.set(key, await protectedLists(e.userId));
    if (e.expiresAt <= now) {
      await close(e, "expired", "system", "expire", now);
      continue;
    }
    if (!open.has(String(e.sightingId))) {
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
    // Conditional, so a cancel that landed since the find above wins.
    const r = await BlockEntry.updateOne(
      { _id: e._id, status: "pending" },
      { $set: { status: "active", activatedAt: now } }
    );
    if (r.modifiedCount) {
      await audit(e.userId, {
        entryId: e._id,
        actor: "system",
        action: "activate",
        host: e.host,
        at: now,
      });
    }
  }
}

const needsPush = (e) =>
  !e.defender?.live ||
  (e.url && !e.defender?.urlIndicatorId) ||
  e.defender?.pushedExpiresAt?.getTime() !== e.expiresAt.getTime();

async function recordError(e, err, now) {
  const code = err?.code || "error";
  const changed = e.defender?.error !== code;
  await BlockEntry.updateOne(
    { _id: e._id },
    { $set: { "defender.error": code, "defender.lastAttemptAt": now } }
  );
  await BlockConfig.updateOne({ userId: e.userId }, { $set: { "defender.lastError": code } });
  if (changed && e.removedReason !== "account_deleted") {
    await audit(e.userId, {
      entryId: e._id,
      actor: "system",
      action: "defender_error",
      host: e.host,
      detail: { code, message: String(err?.message || "").slice(0, 200) },
      at: now,
    });
  }
  if (code !== "cap_reached") logger.warn({ code, entry: String(e._id) }, "defender call failed");
}

/**
 * Delete an entry's indicators from the tenant they were pushed to and mark them gone.
 * `action` is defender_delete (entry removed) or defender_withdraw (pushing off, tenant changed).
 * @returns {Promise<number>} indicators deleted
 */
async function withdraw(e, client, now, action) {
  const tenantId = e.defender.tenantId;
  const ids = [e.defender.domainIndicatorId, e.defender.urlIndicatorId].filter(Boolean);
  if (tenantId) for (const id of ids) await client.remove(tenantId, id);
  if (e.removedReason === "account_deleted") {
    await BlockEntry.deleteOne({ _id: e._id });
    return ids.length;
  }
  await BlockEntry.updateOne(
    { _id: e._id },
    {
      $set: { "defender.deletedAt": now },
      $unset: {
        "defender.live": 1,
        "defender.domainIndicatorId": 1,
        "defender.urlIndicatorId": 1,
        "defender.pushedExpiresAt": 1,
        "defender.error": 1,
      },
    }
  );
  await audit(e.userId, {
    entryId: e._id,
    actor: "system",
    action,
    host: e.host,
    detail: { ids, tenantId },
    at: now,
  });
  return ids.length;
}

/**
 * Indicators that must leave a tenant: the entry was removed, the account turned pushing off or
 * disconnected, or it now points at another tenant.
 * @returns {Promise<number>} indicators deleted
 */
async function withdrawStale(client, now) {
  const rows = await BlockEntry.find({ "defender.live": true }).sort({ _id: 1 });
  const cfgs = new Map();
  const stopped = new Set();
  let deleted = 0;
  for (const e of rows) {
    const key = String(e.userId);
    if (!cfgs.has(key)) cfgs.set(key, await BlockConfig.findOne({ userId: e.userId }).lean());
    const cfg = cfgs.get(key);
    const pushing = Boolean(cfg?.defender?.enabled && cfg.defender.tenantId);
    const stale =
      e.status === "removed" || !pushing || cfg.defender.tenantId !== e.defender.tenantId;
    if (!stale || stopped.has(e.defender.tenantId) || !due(e.defender, now)) continue;
    try {
      deleted += await withdraw(
        e,
        client,
        now,
        e.status === "removed" ? "defender_delete" : "defender_withdraw"
      );
    } catch (err) {
      await recordError(e, err, now);
      if (STOP_TENANT.has(err?.code)) stopped.add(e.defender.tenantId);
    }
  }
  return deleted;
}

/** Push active entries of one account to its Defender tenant. Stops on a tenant-wide error. */
async function pushAccount(cfg, client, now, maxIndicators) {
  const tenantId = cfg.defender.tenantId;
  const active = await BlockEntry.find({ userId: cfg.userId, status: "active" }).sort({ _id: 1 });
  const lists = await protectedLists(cfg.userId);
  let held = active.filter((e) => e.defender?.live).length;
  for (const e of active) {
    if (!needsPush(e) || !due(e.defender, now)) continue;
    // Still live in another tenant: withdrawStale deletes it there first.
    if (e.defender?.live && e.defender.tenantId !== tenantId) continue;
    const check = guards.checkHost(e.host, lists);
    if (!check.ok) {
      // Became a watched or partner domain since activation: close it instead of pushing.
      await close(e, `guard:${check.reason}`, "system", "guard_remove", now, {
        reason: check.reason,
      });
      continue;
    }
    if (!e.defender?.live && held >= maxIndicators) {
      if (e.defender?.error !== "cap_reached")
        await recordError(e, { code: "cap_reached", message: `cap ${maxIndicators}` }, now);
      continue;
    }
    const domain = await Domain.findById(e.domainId).select("name").lean();
    const name = domain?.name || "your domain";
    try {
      const d = await client.submit(tenantId, indicatorFor(e, "domain", name));
      // Recorded at once, so a failure on the URL indicator still leaves this one deletable.
      await BlockEntry.updateOne(
        { _id: e._id },
        {
          $set: {
            "defender.live": true,
            "defender.tenantId": tenantId,
            "defender.domainIndicatorId": d.id,
          },
        }
      );
      if (!e.defender?.live) held += 1;
      const set = {
        "defender.pushedAt": now,
        "defender.pushedExpiresAt": e.expiresAt,
        "defender.lastAttemptAt": now,
      };
      if (e.url) {
        const u = await client.submit(tenantId, indicatorFor(e, "url", name));
        set["defender.urlIndicatorId"] = u.id;
      }
      await BlockEntry.updateOne({ _id: e._id }, { $set: set, $unset: { "defender.error": 1 } });
      await BlockConfig.updateOne({ _id: cfg._id }, { $unset: { "defender.lastError": 1 } });
      await audit(e.userId, {
        entryId: e._id,
        actor: "system",
        action: "defender_push",
        host: e.host,
        detail: {
          domainIndicatorId: d.id,
          urlIndicatorId: set["defender.urlIndicatorId"],
          expiresAt: e.expiresAt,
        },
        at: now,
      });
    } catch (err) {
      await recordError(e, err, now);
      if (STOP_TENANT.has(err?.code)) return;
    }
  }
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
 * Every few minutes: close entries whose sighting closed, activate due entries, withdraw stale
 * indicators, push active entries.
 * @param {{ now?: Date, client?: any, maxIndicators?: number }} [opts]
 */
async function runTick({ now = new Date(), client, maxIndicators } = {}) {
  await closeClosedSightings(now);
  await activateDue(now);
  const c = client === undefined ? defaultClient() : client;
  if (!c) return;
  const max = maxIndicators ?? blockingConfig.get().BLOCK_MDE_MAX;
  await withdrawStale(c, now);
  const accounts = await BlockConfig.find({
    "defender.enabled": true,
    "defender.tenantId": { $exists: true },
  });
  for (const cfg of accounts) await pushAccount(cfg, c, now, max);
}

/**
 * Nightly: expire, close entries whose sighting closed or that fail a guard, delete indicators.
 * @param {{ now?: Date, client?: any }} [opts]
 * @returns {Promise<{ expired: number, closed: number, guarded: number, deleted: number }>}
 */
async function runCleanup({ now = new Date(), client } = {}) {
  const r = { expired: 0, closed: 0, guarded: 0, deleted: 0 };
  for (const e of await BlockEntry.find({ status: { $in: LIVE }, expiresAt: { $lte: now } })) {
    if (await close(e, "expired", "system", "expire", now)) r.expired += 1;
  }
  r.closed = await closeClosedSightings(now);
  const users = await BlockEntry.distinct("userId", { status: { $in: LIVE } });
  for (const userId of users) r.guarded += await enforceGuards(userId, { now });
  const c = client === undefined ? defaultClient() : client;
  if (c) r.deleted = await withdrawStale(c, now);
  return r;
}

const dayKey = (d) => d.toISOString().slice(0, 10);

/**
 * In-process timer: cleanup at start and once per UTC day from `cleanupHourUtc`, a tick every
 * `tickMs`. One step at a time; a slow step makes the next timer fire a no-op. One Defender
 * client for the scheduler's life, so its token cache and call budgets hold across ticks.
 * The app runs as one process; a second process would run the jobs twice (see the spec).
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
  const c = client === undefined ? defaultClient() : client;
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
        await cleanup({ now: t, client: c });
      }
      await tick({ now: t, client: c });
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
