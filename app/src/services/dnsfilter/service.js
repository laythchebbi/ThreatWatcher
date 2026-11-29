const { Domain, Sighting } = require("../../models");
const DnsFilterEntry = require("../../models/dnsFilterEntry");
const DnsFilterConfig = require("../../models/dnsFilterConfig");
const guards = require("./guards");
const secrets = require("./secrets");
const feeds = require("./feeds");
const dnsConfig = require("./config");
const { audit } = require("./audit");
const { API, KINDS } = require("./providers");
const mail = require("./mail");

/**
 * Everything a signed-in customer can do with DNS-filter blocks (spec
 * 2026-11-29-dns-filter-design.md). Every change writes an audit row. The jobs in jobs.js do
 * the activation, pushing, expiry and nightly checks.
 */

const HOUR_MS = 3600 * 1000;

/** The account's config row, created on first use. */
async function getConfig(userId) {
  return (
    (await DnsFilterConfig.findOne({ userId })) ||
    DnsFilterConfig.findOneAndUpdate(
      { userId },
      { $setOnInsert: { userId } },
      { upsert: true, new: true }
    )
  );
}

/** Watched domain names and partner domains: never blocked. */
async function protectedLists(userId, cfg) {
  const own = (await Domain.find({ userId }, { name: 1 }).lean()).map((d) => d.name);
  return { own, partners: (cfg && cfg.partners) || [] };
}

/** True when the vendor holds credentials and is not being disconnected. */
function connected(cfg, kind) {
  const c = cfg && cfg[kind];
  if (!c || c.disconnecting) return false;
  if (kind === "cloudflare") return Boolean(c.accountId && c.listId && c.token);
  if (kind === "umbrella") return Boolean(c.listId && c.apiKey && c.apiSecret);
  return Boolean(c.profile && c.apiKey);
}

/** Opened credentials for a vendor client. */
function credentials(cfg, kind) {
  const c = cfg[kind];
  if (kind === "cloudflare")
    return { accountId: c.accountId, listId: c.listId, token: secrets.open(c.token) };
  if (kind === "umbrella")
    return {
      listId: c.listId,
      apiKey: secrets.open(c.apiKey),
      apiSecret: secrets.open(c.apiSecret),
    };
  return { profile: c.profile, apiKey: secrets.open(c.apiKey) };
}

/** Where a block will apply, in words, for the confirm page and the email. */
function placesFor(cfg) {
  const places = KINDS.filter((k) => connected(cfg, k)).map((k) => API[k].label);
  if (cfg && cfg.feedTokenHash) places.push("RPZ feed", "Windows DNS script");
  return places;
}

/**
 * Confirm one open sighting as malicious. The entry is pending for the warning period.
 * @param {{ _id: any, email: string }} user
 * @param {{ sightingId: any, days?: any, confirmed: boolean }} input
 * @returns {Promise<{ ok: boolean, entry?: any, reason?: string }>}
 */
async function confirm(user, { sightingId, days, confirmed }, now = new Date()) {
  if (confirmed !== true) return { ok: false, reason: "not_confirmed" };
  const sighting = await Sighting.findOne({ _id: sightingId, userId: user._id }).catch(() => null);
  if (!sighting) return { ok: false, reason: "not_found" };
  if (sighting.state !== "open") return { ok: false, reason: "sighting_closed" };
  const cfg = await getConfig(user._id);
  const d = days === undefined || days === "" ? cfg.days : guards.validDays(days);
  if (d === null) return { ok: false, reason: "bad_days" };
  const host = guards.normaliseHost(sighting.lookalike);
  const check = guards.checkHost(sighting.lookalike, await protectedLists(user._id, cfg));
  if (!check.ok) return { ok: false, reason: check.reason };
  const live = await DnsFilterEntry.countDocuments({
    userId: user._id,
    liveKey: { $exists: true },
  });
  if (live >= dnsConfig.get().DNSFILTER_MAX_ACTIVE) return { ok: false, reason: "cap_reached" };
  if (await DnsFilterEntry.exists({ userId: user._id, liveKey: host }))
    return { ok: false, reason: "already_blocked" };
  const activatesAt = new Date(now.getTime() + cfg.warnHours * HOUR_MS);
  let entry;
  try {
    entry = await DnsFilterEntry.create({
      userId: user._id,
      sightingId: sighting._id,
      domainId: sighting.domainId,
      host,
      liveKey: host,
      days: d,
      activatesAt,
      expiresAt: guards.expiryFrom(activatesAt, d),
    });
  } catch (err) {
    if (err && err.code === 11000) return { ok: false, reason: "already_blocked" };
    throw err;
  }
  await audit(user._id, {
    entryId: entry._id,
    actor: "user",
    action: "confirm",
    host,
    detail: { days: d, warnHours: cfg.warnHours, activatesAt, expiresAt: entry.expiresAt },
    at: now,
  });
  await mail.scheduled(user, entry, placesFor(cfg));
  return { ok: true, entry };
}

async function ownEntry(user, entryId) {
  return DnsFilterEntry.findOne({ _id: entryId, userId: user._id }).catch(() => null);
}

/**
 * Move an entry out of the live set. Pending entries were never pushed, so they end at once;
 * active ones go to `removing` and the tick deletes them at each vendor.
 */
function endEntry(entry, reason, now) {
  if (entry.state === "pending") {
    entry.state = "cancelled";
    entry.cancelledAt = now;
    entry.liveKey = undefined;
  } else if (entry.state === "active") {
    entry.state = "removing";
    entry.endedAt = now < entry.expiresAt ? now : entry.expiresAt;
    for (const t of entry.targets) {
      if (t.state === "pushed") t.state = "removing";
      else if (t.state === "pending" || t.state === "failed") t.state = "removed";
    }
  }
  entry.endReason = reason;
}

/** Cancel a pending block or remove an active one. */
async function cancel(user, entryId, now = new Date()) {
  const entry = await ownEntry(user, entryId);
  if (!entry || !["pending", "active"].includes(entry.state))
    return { ok: false, reason: "not_found" };
  const was = entry.state;
  endEntry(entry, "removed_by_user", now);
  await entry.save();
  await audit(user._id, {
    entryId: entry._id,
    actor: "user",
    action: was === "pending" ? "cancel" : "remove",
    host: entry.host,
    at: now,
  });
  return { ok: true, entry };
}

/** Set a new expiry, `days` from now (active) or from activation (pending). */
async function renew(user, entryId, days, now = new Date()) {
  const d = guards.validDays(days);
  if (d === null) return { ok: false, reason: "bad_days" };
  const entry = await ownEntry(user, entryId);
  if (!entry || !["pending", "active"].includes(entry.state))
    return { ok: false, reason: "not_found" };
  const from = entry.state === "pending" ? entry.activatesAt : now;
  const before = entry.expiresAt;
  entry.expiresAt = guards.expiryFrom(from, d);
  entry.days = d;
  await entry.save();
  await audit(user._id, {
    entryId: entry._id,
    actor: "user",
    action: "renew",
    host: entry.host,
    detail: { from: before, to: entry.expiresAt },
    at: now,
  });
  return { ok: true, entry };
}

/** One host per line (or comma separated). Returns what was kept and what was refused. */
async function setPartners(user, text) {
  const raw = String(text || "")
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 200);
  const partners = [];
  const rejected = [];
  for (const r of raw) {
    const h = guards.normaliseHost(r);
    if (h && !partners.includes(h)) partners.push(h);
    else if (!h) rejected.push(r);
  }
  const cfg = await getConfig(user._id);
  const before = cfg.partners.slice();
  cfg.partners = partners;
  await cfg.save();
  await audit(user._id, { actor: "user", action: "partners", detail: { before, after: partners } });
  return { partners, rejected };
}

/** Default warning hours and expiry days for new blocks. */
async function setDefaults(user, { warnHours, days }) {
  const w = guards.validWarnHours(warnHours);
  const d = guards.validDays(days);
  if (w === null) return { ok: false, reason: "bad_warn" };
  if (d === null) return { ok: false, reason: "bad_days" };
  const cfg = await getConfig(user._id);
  cfg.warnHours = w;
  cfg.days = d;
  await cfg.save();
  await audit(user._id, { actor: "user", action: "defaults", detail: { warnHours: w, days: d } });
  return { ok: true };
}

const CONNECT_FIELDS = {
  cloudflare: {
    accountId: /^[0-9a-f]{32}$/,
    listId: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  },
  umbrella: { listId: /^\d{1,12}$/ },
  nextdns: { profile: /^[a-z0-9]{1,32}$/i },
};
const SECRET_FIELDS = {
  cloudflare: ["token"],
  umbrella: ["apiKey", "apiSecret"],
  nextdns: ["apiKey"],
};

/**
 * Store a vendor connection. Ids are checked against the vendor's format; secrets are sealed
 * and never shown again. A secret left empty keeps the stored one (to change only an id).
 */
async function connect(user, kind, fields) {
  if (!KINDS.includes(kind)) return { ok: false, reason: "unknown_provider" };
  const cfg = await getConfig(user._id);
  const ids = {};
  for (const [name, re] of Object.entries(CONNECT_FIELDS[kind])) {
    const v = String(fields[name] || "")
      .trim()
      .toLowerCase();
    if (!re.test(v)) return { ok: false, reason: "bad_field", field: name };
    ids[name] = v;
  }
  const sealed = {};
  for (const name of SECRET_FIELDS[kind]) {
    const v = String(fields[name] || "").trim();
    if (v.length > 512) return { ok: false, reason: "bad_field", field: name };
    if (v) sealed[name] = secrets.seal(v);
    else if (!cfg[kind] || !cfg[kind][name]) return { ok: false, reason: "bad_field", field: name };
  }
  if (cfg[kind] && cfg[kind].disconnecting) return { ok: false, reason: "disconnecting" };
  const values = {
    ...ids,
    ...sealed,
    connectedAt: new Date(),
    disconnecting: false,
    lastError: undefined,
    pausedUntil: undefined,
  };
  for (const [k, v] of Object.entries(values)) cfg.set(`${kind}.${k}`, v);
  await cfg.save();
  await audit(user._id, { actor: "user", action: "connect", detail: { provider: kind, ...ids } });
  return { ok: true };
}

/** Start a disconnect: the tick removes what we pushed, then forgets the credentials. */
async function disconnect(user, kind) {
  if (!KINDS.includes(kind)) return { ok: false, reason: "unknown_provider" };
  const cfg = await getConfig(user._id);
  if (!cfg[kind] || !(cfg[kind].token || cfg[kind].apiKey))
    return { ok: false, reason: "not_connected" };
  cfg[kind].disconnecting = true;
  await cfg.save();
  await audit(user._id, { actor: "user", action: "disconnect", detail: { provider: kind } });
  return { ok: true };
}

/** New feed token. The plain value is returned once; only its hash is stored. */
async function rotateToken(user) {
  const token = secrets.newToken();
  const cfg = await getConfig(user._id);
  const had = Boolean(cfg.feedTokenHash);
  cfg.feedTokenHash = secrets.hashToken(token);
  cfg.feedTokenAt = new Date();
  await cfg.save();
  await audit(user._id, { actor: "user", action: "feed_token", detail: { rotated: had } });
  return token;
}

/** The config row a feed token belongs to, or null. */
async function byToken(token) {
  if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  return DnsFilterConfig.findOne({ feedTokenHash: secrets.hashToken(token) });
}

/** Entries that can be listed (or that changed the listed set), for the feeds. */
function feedEntries(userId) {
  return DnsFilterEntry.find(
    { userId, activatedAt: { $exists: true } },
    { host: 1, state: 1, activatedAt: 1, endedAt: 1, expiresAt: 1 }
  ).lean();
}

async function protectedFlat(cfg) {
  const p = await protectedLists(cfg.userId, cfg);
  return [...new Set([...p.own, ...p.partners])].sort();
}

/** The Windows script's JSON feed for a config row. */
async function feedFor(cfg, now = new Date()) {
  return feeds.windowsFeed({
    account: String(cfg.userId),
    entries: /** @type {any[]} */ (await feedEntries(cfg.userId)),
    protectedDomains: await protectedFlat(cfg),
    now,
  });
}

/** The RPZ zone text for a config row. */
async function rpzFor(cfg, now = new Date(), opts = {}) {
  return feeds.rpzZone(/** @type {any[]} */ (await feedEntries(cfg.userId)), now, opts);
}

/** Record when a feed was last pulled (not an audit row; see spec "Audit log"). */
function notePull(cfg, which, now = new Date()) {
  return DnsFilterConfig.updateOne({ _id: cfg._id }, { $set: { [`lastPull.${which}`]: now } });
}

/** Drop every DNS-filter row of one account: config (with vendor secrets), entries, audit. */
async function purgeAccount(userId) {
  await DnsFilterConfig.deleteMany({ userId });
  await DnsFilterEntry.deleteMany({ userId });
  await require("../../models/dnsFilterAudit").deleteMany({ userId });
}

/**
 * Account deletion. Live entries end now and the feed token stops working. Blocks already in a
 * vendor list stay as `removing` with the vendor marked disconnecting, so the next tick removes
 * them with the stored credentials; jobs.js then purges the rest (or after 30 days regardless).
 * An account with nothing left at a vendor loses all its rows here.
 */
async function releaseAccount(userId, { now = new Date() } = {}) {
  const live = await DnsFilterEntry.find({ userId, state: { $in: ["pending", "active"] } });
  for (const entry of live) {
    endEntry(entry, "account_deleted", now);
    await entry.save();
  }
  const cfg = await DnsFilterConfig.findOne({ userId });
  const removing = await DnsFilterEntry.exists({ userId, state: "removing" });
  if (!cfg || !removing) return purgeAccount(userId);
  await DnsFilterEntry.deleteMany({ userId, state: { $in: ["removed", "cancelled"] } });
  await require("../../models/dnsFilterAudit").deleteMany({ userId });
  for (const kind of KINDS) {
    if (cfg[kind] && (cfg[kind].token || cfg[kind].apiKey)) cfg.set(`${kind}.disconnecting`, true);
  }
  cfg.feedTokenHash = undefined;
  cfg.feedTokenAt = undefined;
  cfg.accountDeletedAt = now;
  await cfg.save();
}

module.exports = {
  getConfig,
  protectedLists,
  connected,
  credentials,
  placesFor,
  confirm,
  cancel,
  renew,
  endEntry,
  setPartners,
  setDefaults,
  connect,
  disconnect,
  rotateToken,
  byToken,
  feedFor,
  rpzFor,
  notePull,
  releaseAccount,
  purgeAccount,
};
