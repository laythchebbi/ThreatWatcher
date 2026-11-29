const logger = require("../../logger");
const { Sighting } = require("../../models");
const DnsFilterEntry = require("../../models/dnsFilterEntry");
const DnsFilterConfig = require("../../models/dnsFilterConfig");
const guards = require("./guards");
const service = require("./service");
const { audit } = require("./audit");
const { API, KINDS } = require("./providers");

/**
 * The DNS-filter jobs (spec "Guards"): a minute tick that activates, expires, pushes and
 * removes, and a nightly cleanup that checks every live entry again.
 * deps: { now: Date, fetch?, timeoutMs? } (fetch and timeoutMs go to the vendor clients).
 */

const MAX_BACKOFF_MS = 6 * 3600 * 1000;
const SECRET_PATHS = {
  cloudflare: ["accountId", "listId", "token"],
  umbrella: ["listId", "apiKey", "apiSecret"],
  nextdns: ["profile", "apiKey"],
};

const day = (d) => d.toISOString().slice(0, 10);
const comment = (e) => `Threat Watcher: confirmed lookalike, until ${day(e.expiresAt)}`;

/**
 * Is the entry still allowed? Sighting open and host clear of own and partner domains.
 * @returns {Promise<{ ok: boolean, reason?: string }>}
 */
async function revalidate(entry, lists) {
  const sighting = await Sighting.findOne(
    { _id: entry.sightingId, userId: entry.userId },
    { state: 1 }
  );
  if (!sighting) return { ok: false, reason: "sighting_deleted" };
  if (sighting.state !== "open") return { ok: false, reason: "sighting_closed" };
  return guards.checkHost(entry.host, lists);
}

/** Protected lists, read once per account per run. */
function listsCache() {
  const cache = new Map();
  return async (userId) => {
    const k = String(userId);
    if (!cache.has(k)) {
      const cfg = await DnsFilterConfig.findOne({ userId });
      cache.set(k, await service.protectedLists(userId, cfg));
    }
    return cache.get(k);
  };
}

async function activateDue(now, lists) {
  const due = await DnsFilterEntry.find({ state: "pending", activatesAt: { $lte: now } }).limit(
    500
  );
  for (const entry of due) {
    const check = await revalidate(entry, await lists(entry.userId));
    if (!check.ok) {
      service.endEntry(entry, check.reason, now);
      await entry.save();
      await audit(entry.userId, {
        entryId: entry._id,
        actor: "system",
        action: "activation_refused",
        host: entry.host,
        detail: { reason: check.reason },
        at: now,
      });
      continue;
    }
    const cfg = await DnsFilterConfig.findOne({ userId: entry.userId });
    entry.state = "active";
    entry.activatedAt = now;
    entry.set(
      "targets",
      KINDS.filter((k) => service.connected(cfg, k)).map((kind) => ({ kind, state: "pending" }))
    );
    await entry.save();
    await audit(entry.userId, {
      entryId: entry._id,
      actor: "system",
      action: "activate",
      host: entry.host,
      detail: { expiresAt: entry.expiresAt },
      at: now,
    });
  }
}

async function expireDue(now) {
  const due = await DnsFilterEntry.find({ state: "active", expiresAt: { $lte: now } }).limit(1000);
  for (const entry of due) {
    service.endEntry(entry, "expired", now);
    await entry.save();
    await audit(entry.userId, {
      entryId: entry._id,
      actor: "system",
      action: "expire",
      host: entry.host,
      at: now,
    });
  }
}

const backoff = (attempts) => Math.min(MAX_BACKOFF_MS, 60_000 * 2 ** attempts);
const ready = (t, now) =>
  !t.lastTryAt || t.lastTryAt.getTime() + backoff(t.attempts) <= now.getTime();

/** Push and remove one account's entries at one vendor. */
async function syncKind(cfg, kind, entries, deps, now, lists) {
  const c = cfg[kind] || {};
  const isConn = service.connected(cfg, kind);
  const pairs = [];
  for (const entry of entries) {
    let t = entry.targets.find((x) => x.kind === kind);
    if (isConn && entry.state === "active") {
      if (!t) {
        entry.targets.push({ kind, state: "pending" });
        t = entry.targets[entry.targets.length - 1];
      } else if (t.state === "removed") t.state = "pending";
    }
    if (t && c.disconnecting) {
      if (t.state === "pushed") t.state = "removing";
      else if (t.state === "pending") t.state = "removed";
    }
    if (t && (t.state === "removing" || (t.state === "pending" && entry.state === "active")))
      pairs.push({ entry, t });
  }
  const hasCreds = isConn || (c.disconnecting && SECRET_PATHS[kind].every((p) => c[p]));
  const work = pairs.filter((p) => ready(p.t, now));
  if (!work.length || !hasCreds) return;
  if (c.pausedUntil && c.pausedUntil > now) return;

  const client = API[kind];
  const creds = service.credentials(cfg, kind);
  const call = { fetch: deps.fetch, timeoutMs: deps.timeoutMs };
  const toAdd = [];
  const toRemove = [];
  try {
    const present = await client.list(creds, call);
    const userLists = await lists(cfg.userId);
    for (const p of work) {
      if (p.t.state === "removing") {
        if (present.has(p.entry.host)) toRemove.push(p);
        else {
          p.t.state = "removed";
          p.t.removedAt = now;
        }
      } else if (present.has(p.entry.host)) {
        p.t.state = "preexisting";
        await audit(cfg.userId, {
          entryId: p.entry._id,
          actor: "system",
          action: "preexisting",
          host: p.entry.host,
          detail: { provider: kind },
          at: now,
        });
      } else {
        const check = guards.checkHost(p.entry.host, userLists);
        if (!check.ok) {
          service.endEntry(p.entry, check.reason, now);
          await audit(cfg.userId, {
            entryId: p.entry._id,
            actor: "system",
            action: "cleanup_remove",
            host: p.entry.host,
            detail: { reason: check.reason },
            at: now,
          });
        } else toAdd.push(p);
      }
    }
    const adds = toAdd.slice(0, client.maxPerTick);
    const removes = toRemove.slice(0, client.maxPerTick);
    if (adds.length) {
      await client.add(
        creds,
        adds.map((p) => ({ host: p.entry.host, comment: comment(p.entry) })),
        call
      );
      for (const p of adds) {
        Object.assign(p.t, { state: "pushed", pushedAt: now, error: undefined, attempts: 0 });
        await audit(cfg.userId, {
          entryId: p.entry._id,
          actor: "system",
          action: "push",
          host: p.entry.host,
          detail: { provider: kind },
          at: now,
        });
      }
    }
    if (removes.length) {
      await client.remove(
        creds,
        removes.map((p) => p.entry.host),
        call
      );
      for (const p of removes) {
        Object.assign(p.t, { state: "removed", removedAt: now, error: undefined });
        await audit(cfg.userId, {
          entryId: p.entry._id,
          actor: "system",
          action: "vendor_remove",
          host: p.entry.host,
          detail: { provider: kind },
          at: now,
        });
      }
    }
    cfg.set(`${kind}.lastOkAt`, now);
    cfg.set(`${kind}.lastError`, undefined);
  } catch (err) {
    const msg = String((err && err.message) || err).slice(0, 300);
    const failed = toAdd.length || toRemove.length ? [...toAdd, ...toRemove] : work;
    for (const p of failed) {
      p.t.attempts = (p.t.attempts || 0) + 1;
      p.t.lastTryAt = now;
      p.t.error = msg;
    }
    cfg.set(`${kind}.lastError`, msg);
    if (err && err.rateLimited)
      cfg.set(`${kind}.pausedUntil`, new Date(now.getTime() + (err.retryAfter || 60) * 1000));
    await audit(cfg.userId, {
      actor: "system",
      action: "push_failed",
      detail: { provider: kind, error: msg, hosts: failed.map((p) => p.entry.host).slice(0, 50) },
      at: now,
    });
    if (!err || err.name !== "ProviderError")
      logger.error({ err, provider: kind }, "dns filter sync failed");
  }
}

/** Forget a vendor's credentials once nothing we pushed is left there. */
async function finishDisconnect(cfg, kind, entries, now) {
  if (!cfg[kind] || !cfg[kind].disconnecting) return;
  const left = entries.some((e) =>
    e.targets.some((t) => t.kind === kind && (t.state === "pushed" || t.state === "removing"))
  );
  if (left) return;
  for (const p of [...SECRET_PATHS[kind], "connectedAt", "pausedUntil", "lastError"])
    cfg.set(`${kind}.${p}`, undefined);
  cfg.set(`${kind}.disconnecting`, false);
  await audit(cfg.userId, {
    actor: "system",
    action: "disconnected",
    detail: { provider: kind },
    at: now,
  });
}

async function syncAccounts(deps, now, lists) {
  const fromEntries = await DnsFilterEntry.distinct("userId", {
    state: { $in: ["active", "removing"] },
  });
  const fromConfigs = await DnsFilterConfig.distinct("userId", {
    $or: KINDS.map((k) => ({ [`${k}.disconnecting`]: true })),
  });
  const ids = [...new Map([...fromEntries, ...fromConfigs].map((id) => [String(id), id])).values()];
  for (const userId of ids) {
    const cfg = await DnsFilterConfig.findOne({ userId });
    if (!cfg) continue;
    const entries = await DnsFilterEntry.find({ userId, state: { $in: ["active", "removing"] } });
    for (const kind of KINDS) {
      await syncKind(cfg, kind, entries, deps, now, lists);
      await finishDisconnect(cfg, kind, entries, now);
    }
    for (const e of entries) if (e.isModified()) await e.save();
    await cfg.save();
  }
}

/** Entries being removed whose every target is done end as `removed`. */
async function finalize(now) {
  const removing = await DnsFilterEntry.find({ state: "removing" }).limit(1000);
  for (const entry of removing) {
    if (!entry.targets.every((t) => t.state === "removed" || t.state === "preexisting")) continue;
    entry.state = "removed";
    entry.removedAt = now;
    entry.liveKey = undefined;
    await entry.save();
    await audit(entry.userId, {
      entryId: entry._id,
      actor: "system",
      action: "removed",
      host: entry.host,
      detail: { reason: entry.endReason },
      at: now,
    });
  }
}

const PURGE_AFTER_MS = 30 * 24 * 3600 * 1000;

/**
 * Deleted accounts: purge once nothing is left to remove at a vendor, or after 30 days even if
 * a vendor kept refusing (the credentials must not outlive the account for long).
 */
async function purgeDeleted(now) {
  const gone = await DnsFilterConfig.find({ accountDeletedAt: { $exists: true } });
  for (const cfg of gone) {
    const busy =
      KINDS.some((k) => cfg[k] && cfg[k].disconnecting) ||
      (await DnsFilterEntry.exists({
        userId: cfg.userId,
        state: { $in: ["pending", "active", "removing"] },
      }));
    const overdue = now.getTime() - cfg.accountDeletedAt.getTime() >= PURGE_AFTER_MS;
    if (busy && !overdue) continue;
    if (busy)
      logger.warn({ userId: String(cfg.userId) }, "dns filter purge left blocks at a vendor");
    await service.purgeAccount(cfg.userId);
  }
}

/** The minute tick. */
async function tick(deps = {}) {
  const now = deps.now || new Date();
  const lists = listsCache();
  await activateDue(now, lists);
  await expireDue(now);
  await syncAccounts(deps, now, lists);
  await finalize(now);
  await purgeDeleted(now);
}

/** Nightly: check every live entry again, then run a tick to carry out the removals. */
async function cleanup(deps = {}) {
  const now = deps.now || new Date();
  const lists = listsCache();
  const live = await DnsFilterEntry.find({ state: { $in: ["pending", "active"] } });
  for (const entry of live) {
    const check = await revalidate(entry, await lists(entry.userId));
    if (check.ok) continue;
    service.endEntry(entry, check.reason, now);
    await entry.save();
    await audit(entry.userId, {
      entryId: entry._id,
      actor: "system",
      action: "cleanup_remove",
      host: entry.host,
      detail: { reason: check.reason },
      at: now,
    });
  }
  await tick({ ...deps, now });
}

/** Next 03:00 UTC strictly after `t`. */
function nextCleanupAfter(t) {
  const d = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate(), 3));
  if (d <= t) d.setUTCDate(d.getUTCDate() + 1);
  return d;
}

/**
 * In-process scheduler: cleanup at start and after each 03:00 UTC, a tick every minute.
 * Steps never overlap.
 */
function createScheduler({
  deps = {},
  now = () => new Date(),
  intervalMs = 60_000,
  run = { tick, cleanup },
} = {}) {
  let nextCleanup = null;
  let running = null;
  let timer = null;

  async function doStep() {
    const t = now();
    if (!nextCleanup || t >= nextCleanup) {
      await run.cleanup({ ...deps, now: t });
      nextCleanup = nextCleanupAfter(t);
    }
    await run.tick({ ...deps, now: t });
  }

  function step() {
    running ||= doStep().finally(() => {
      running = null;
    });
    return running;
  }

  const safeStep = () => step().catch((err) => logger.error({ err }, "dns filter step failed"));

  function start() {
    if (timer) return;
    timer = setInterval(safeStep, intervalMs);
    timer.unref();
    safeStep();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (running) await running.catch(() => {});
  }

  return { start, stop, step };
}

module.exports = { tick, cleanup, createScheduler, nextCleanupAfter };
