const crypto = require("node:crypto");
const mongoose = require("mongoose");
const mailer = require("../../lib/mailer");
const { Domain, Sighting } = require("../../models");
const BlockEntry = require("../../models/blockEntry");
const BlockConfig = require("../../models/blockConfig");
const guards = require("./guards");
const { audit } = require("./audit");
const mail = require("./mail");

const HOUR = 3600_000;
const DAY = 24 * HOUR;
const MAX_PARTNERS = 50;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const LIVE = ["pending", "active"];

const asId = (v) => (mongoose.isValidObjectId(v) ? new mongoose.Types.ObjectId(String(v)) : null);
const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

/** The account's blocking settings, created with defaults on first use. */
async function getConfig(userId) {
  return BlockConfig.findOneAndUpdate(
    { userId },
    { $setOnInsert: { userId } },
    { upsert: true, new: true, setDefaultsOnInsert: true }
  );
}

/** Watched and partner domains: never blocked. */
async function protectedLists(userId) {
  const [domains, cfg] = await Promise.all([
    Domain.find({ userId }).select("name").lean(),
    BlockConfig.findOne({ userId }).select("partners").lean(),
  ]);
  return { own: domains.map((d) => d.name), partners: cfg?.partners || [] };
}

/**
 * Confirm an open sighting for blocking. The entry stays `pending` for the warning period.
 * @returns {Promise<{ ok: boolean, entry?: any, reason?: string, mailFailed?: boolean }>}
 */
async function confirmBlock(user, { sightingId, days, url, confirmed }, { now = new Date() } = {}) {
  if (confirmed !== true) return { ok: false, reason: "not_confirmed" };
  const id = asId(sightingId);
  const sighting = id ? await Sighting.findOne({ _id: id, userId: user._id }) : null;
  if (!sighting) return { ok: false, reason: "not_found" };
  if (sighting.state !== "open") return { ok: false, reason: "sighting_closed" };
  const d = guards.validDays(days);
  if (!d) return { ok: false, reason: "invalid_days" };
  const host = guards.normaliseHost(sighting.lookalike);
  const check = guards.checkHost(host || "", await protectedLists(user._id));
  if (!check.ok) return check;
  let pageUrl;
  if (url) {
    pageUrl = guards.checkUrl(url, host);
    if (!pageUrl) return { ok: false, reason: "invalid_url" };
  }
  if (await BlockEntry.exists({ userId: user._id, host, status: { $in: LIVE } }))
    return { ok: false, reason: "duplicate" };

  const cfg = await getConfig(user._id);
  const activateAt = new Date(now.getTime() + cfg.warnHours * HOUR);
  let entry;
  try {
    entry = await BlockEntry.create({
      userId: user._id,
      domainId: sighting.domainId,
      sightingId: sighting._id,
      host,
      liveHost: host,
      url: pageUrl,
      severity: sighting.severity,
      status: "pending",
      confirmedAt: now,
      activateAt,
      expiresAt: new Date(activateAt.getTime() + d * DAY),
    });
  } catch (err) {
    if (err?.code === 11000) return { ok: false, reason: "duplicate" };
    throw err;
  }
  await audit(user._id, {
    entryId: entry._id,
    actor: "user",
    action: "confirm",
    host,
    detail: { days: d, url: pageUrl, warnHours: cfg.warnHours },
    at: now,
  });
  // The confirm page and the pending list are the first warning; the email is the second.
  // A failed send must not turn into a 500 after the entry exists, so it is recorded instead.
  let mailFailed = false;
  try {
    await mailer.send({ to: user.email, ...mail.blockPending(entry) });
  } catch (err) {
    mailFailed = true;
    await audit(user._id, {
      entryId: entry._id,
      actor: "system",
      action: "warn_mail_failed",
      host,
      detail: { message: String(err?.message || "").slice(0, 200) },
      at: now,
    });
  }
  return { ok: true, entry, mailFailed };
}

async function ownEntry(user, entryId) {
  const id = asId(entryId);
  return id ? BlockEntry.findOne({ _id: id, userId: user._id }) : null;
}

/**
 * Move an entry to `removed`, atomically: only from one of `from`, so a cancel racing an
 * activation (or cleanup racing a renew) cannot be overwritten by a stale document.
 * @returns {Promise<boolean>} true when this call closed it
 */
async function close(entry, reason, actor, action, now, detail, from = LIVE) {
  const r = await BlockEntry.updateOne(
    { _id: entry._id, status: { $in: from } },
    {
      $set: { status: "removed", removedAt: now, removedReason: reason },
      $unset: { liveHost: 1 },
    }
  );
  if (!r.modifiedCount) return false;
  entry.status = "removed";
  entry.removedReason = reason;
  await audit(entry.userId, {
    entryId: entry._id,
    actor,
    action,
    host: entry.host,
    detail,
    at: now,
  });
  return true;
}

/** Stop a pending entry before it activates. */
async function cancelBlock(user, entryId, { now = new Date() } = {}) {
  const entry = await ownEntry(user, entryId);
  if (!entry) return "not_found";
  if (entry.status !== "pending") return "not_pending";
  if (!(await close(entry, "cancelled", "user", "cancel", now, undefined, ["pending"])))
    return "not_pending";
  return "ok";
}

/** Lift an active block. The next tick deletes the Defender indicators; the feed drops it at once. */
async function removeBlock(user, entryId, { now = new Date() } = {}) {
  const entry = await ownEntry(user, entryId);
  if (!entry) return "not_found";
  if (entry.status !== "active") return "not_active";
  if (!(await close(entry, "removed", "user", "remove", now, undefined, ["active"])))
    return "not_active";
  return "ok";
}

/** New expiry `days` after activation (or after now, if already active). Never unlimited. */
async function renewBlock(user, entryId, days, { now = new Date() } = {}) {
  const entry = await ownEntry(user, entryId);
  if (!entry) return "not_found";
  if (!LIVE.includes(entry.status)) return "not_live";
  const d = guards.validDays(days);
  if (!d) return "invalid_days";
  const from = Math.max(now.getTime(), entry.activateAt.getTime());
  entry.expiresAt = new Date(from + d * DAY);
  const r = await BlockEntry.updateOne(
    { _id: entry._id, status: { $in: LIVE } },
    { $set: { expiresAt: entry.expiresAt } }
  );
  if (!r.modifiedCount) return "not_live";
  await audit(user._id, {
    entryId: entry._id,
    actor: "user",
    action: "renew",
    host: entry.host,
    detail: { days: d, expiresAt: entry.expiresAt },
    at: now,
  });
  return "ok";
}

/**
 * Close every live entry of the account that now fails a guard.
 * @returns {Promise<number>} entries removed
 */
async function enforceGuards(userId, { now = new Date(), actor = "system" } = {}) {
  const lists = await protectedLists(userId);
  const live = await BlockEntry.find({ userId, status: { $in: LIVE } });
  let n = 0;
  for (const e of live) {
    const check = guards.checkHost(e.host, lists);
    if (!check.ok) {
      await close(e, `guard:${check.reason}`, actor, "guard_remove", now, { reason: check.reason });
      n += 1;
    }
  }
  return n;
}

/**
 * Replace the partner list from free text (lines or commas). Invalid names are returned, not saved.
 * @returns {Promise<{ partners: string[], invalid: string[], overflow: number, removed: number }>}
 */
async function setPartners(user, text, { now = new Date() } = {}) {
  const parts = String(text || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const partners = [];
  const invalid = [];
  for (const p of parts) {
    const h = guards.normaliseHost(p);
    if (!h) invalid.push(p);
    else if (!partners.includes(h)) partners.push(h);
  }
  const kept = partners.slice(0, MAX_PARTNERS);
  await getConfig(user._id);
  await BlockConfig.updateOne({ userId: user._id }, { $set: { partners: kept } });
  await audit(user._id, { actor: "user", action: "partners", detail: { partners: kept }, at: now });
  const removed = await enforceGuards(user._id, { now, actor: "user" });
  return { partners: kept, invalid, overflow: partners.length - kept.length, removed };
}

async function setWarnHours(user, hours, { now = new Date() } = {}) {
  const h = guards.validWarnHours(hours);
  if (h === null) return "invalid_hours";
  await getConfig(user._id);
  await BlockConfig.updateOne({ userId: user._id }, { $set: { warnHours: h } });
  await audit(user._id, { actor: "user", action: "warn_hours", detail: { hours: h }, at: now });
  return "ok";
}

/**
 * Bind a Defender tenant to the account. Only called with a tenant ID taken from a verified
 * sign-in of that tenant's Global or Security Administrator (services/blocking/entra.js), never
 * from a form field, and one tenant belongs to one account (unique index).
 * @param {any} user
 * @param {string} tenantId
 * @param {{ now?: Date, by?: object }} [opts]
 * @returns {Promise<"ok"|"invalid_tenant"|"tenant_taken">}
 */
async function bindTenant(user, tenantId, { now = new Date(), by = undefined } = {}) {
  const tid = String(tenantId || "")
    .trim()
    .toLowerCase();
  if (!GUID.test(tid)) return "invalid_tenant";
  const other = await BlockConfig.exists({ "defender.tenantId": tid, userId: { $ne: user._id } });
  if (other) return "tenant_taken";
  await getConfig(user._id);
  try {
    await BlockConfig.updateOne(
      { userId: user._id },
      {
        $set: { "defender.tenantId": tid, "defender.enabled": false, "defender.boundAt": now },
        $unset: { "defender.lastError": 1, "defender.checkedAt": 1 },
      }
    );
  } catch (err) {
    if (err?.code === 11000) return "tenant_taken";
    throw err;
  }
  await audit(user._id, {
    actor: "user",
    action: "defender_connect",
    detail: { tenantId: tid, by },
    at: now,
  });
  return "ok";
}

/** Pushing on or off. Turning it off withdraws the indicators already pushed (next tick). */
async function setDefenderEnabled(user, enabled, { now = new Date() } = {}) {
  const cfg = await getConfig(user._id);
  if (!cfg.defender?.tenantId) return "no_tenant";
  await BlockConfig.updateOne(
    { userId: user._id },
    { $set: { "defender.enabled": Boolean(enabled) } }
  );
  await audit(user._id, {
    actor: "user",
    action: "defender_settings",
    detail: { enabled: Boolean(enabled) },
    at: now,
  });
  return "ok";
}

/** Forget the tenant. Indicators already pushed are withdrawn from it on the next tick. */
async function unbindTenant(user, { now = new Date() } = {}) {
  await getConfig(user._id);
  await BlockConfig.updateOne(
    { userId: user._id },
    {
      $set: { "defender.enabled": false },
      $unset: { "defender.tenantId": 1, "defender.boundAt": 1 },
    }
  );
  await audit(user._id, { actor: "user", action: "defender_disconnect", at: now });
  return "ok";
}

/**
 * Account deletion. Entries whose Defender indicators are still live stay as `removed`
 * tombstones so the next tick can delete them from the tenant (then the row goes); everything
 * else of the account's blocking data goes now.
 */
async function releaseAccount(userId, { now = new Date() } = {}) {
  await BlockEntry.updateMany(
    { userId, "defender.live": true },
    {
      $set: { status: "removed", removedAt: now, removedReason: "account_deleted" },
      $unset: { liveHost: 1 },
    }
  );
  await BlockEntry.deleteMany({ userId, "defender.live": { $ne: true } });
  await require("../../models/blockAudit").deleteMany({ userId });
  await BlockConfig.deleteMany({ userId });
}

/** New feed token (shown once); the old one stops working. */
async function rotateFeedToken(user, { now = new Date() } = {}) {
  const token = crypto.randomBytes(32).toString("base64url");
  await getConfig(user._id);
  await BlockConfig.updateOne(
    { userId: user._id },
    { $set: { "feed.tokenHash": sha256(token), "feed.createdAt": now } }
  );
  await audit(user._id, { actor: "user", action: "feed_token", at: now });
  return token;
}

async function findByFeedToken(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  return BlockConfig.findOne({ "feed.tokenHash": sha256(token) });
}

module.exports = {
  getConfig,
  protectedLists,
  confirmBlock,
  cancelBlock,
  removeBlock,
  renewBlock,
  enforceGuards,
  setPartners,
  setWarnHours,
  bindTenant,
  setDefenderEnabled,
  unbindTenant,
  releaseAccount,
  rotateFeedToken,
  findByFeedToken,
  close,
  LIVE,
};
