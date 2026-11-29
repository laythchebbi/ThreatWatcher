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
 * @returns {Promise<{ ok: boolean, entry?: any, reason?: string }>}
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
  if (cfg.warnHours > 0) {
    await mailer.send({ to: user.email, ...mail.blockPending(entry) });
  }
  return { ok: true, entry };
}

async function ownEntry(user, entryId) {
  const id = asId(entryId);
  return id ? BlockEntry.findOne({ _id: id, userId: user._id }) : null;
}

async function close(entry, reason, actor, action, now, detail) {
  entry.status = "removed";
  entry.liveHost = undefined;
  entry.removedAt = now;
  entry.removedReason = reason;
  await entry.save();
  await audit(entry.userId, {
    entryId: entry._id,
    actor,
    action,
    host: entry.host,
    detail,
    at: now,
  });
}

/** Stop a pending entry before it activates. */
async function cancelBlock(user, entryId, { now = new Date() } = {}) {
  const entry = await ownEntry(user, entryId);
  if (!entry) return "not_found";
  if (entry.status !== "pending") return "not_pending";
  await close(entry, "cancelled", "user", "cancel", now);
  return "ok";
}

/** Lift an active block. The next tick deletes the Defender indicators; the feed drops it at once. */
async function removeBlock(user, entryId, { now = new Date() } = {}) {
  const entry = await ownEntry(user, entryId);
  if (!entry) return "not_found";
  if (entry.status !== "active") return "not_active";
  await close(entry, "removed", "user", "remove", now);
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
  await entry.save();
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
 * @returns {Promise<{ partners: string[], invalid: string[], removed: number }>}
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
  return { partners: kept, invalid, removed };
}

async function setWarnHours(user, hours, { now = new Date() } = {}) {
  const h = guards.validWarnHours(hours);
  if (h === null) return "invalid_hours";
  await getConfig(user._id);
  await BlockConfig.updateOne({ userId: user._id }, { $set: { warnHours: h } });
  await audit(user._id, { actor: "user", action: "warn_hours", detail: { hours: h }, at: now });
  return "ok";
}

/** Defender tenant and on/off. The tenant ID is a GUID; admin consent happens in Entra. */
async function setDefender(user, { tenantId, enabled }, { now = new Date() } = {}) {
  const tid = String(tenantId || "")
    .trim()
    .toLowerCase();
  if (!GUID.test(tid)) return "invalid_tenant";
  await getConfig(user._id);
  await BlockConfig.updateOne(
    { userId: user._id },
    { $set: { "defender.tenantId": tid, "defender.enabled": Boolean(enabled) } }
  );
  await audit(user._id, {
    actor: "user",
    action: "defender_settings",
    detail: { tenantId: tid, enabled: Boolean(enabled) },
    at: now,
  });
  return "ok";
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
  setDefender,
  rotateFeedToken,
  findByFeedToken,
  close,
  LIVE,
};
