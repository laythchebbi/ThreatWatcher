const crypto = require("node:crypto");
const { isValidObjectId } = require("mongoose");
const ApiToken = require("../models/apiToken");
const User = require("../models/user");

const MAX_TOKENS = 10;
const EXPIRY_DAYS = [30, 90, 365, 0]; // 0 = no expiry
const DAY_MS = 24 * 60 * 60 * 1000;
const TOUCH_EVERY_MS = 60 * 1000;

const hash = (token) => crypto.createHash("sha256").update(String(token)).digest("hex");

/**
 * Create a read-only token. The plain value is returned once and never stored.
 * @param {any} user
 * @param {{ name: string, expiresInDays: number }} opts
 * @returns {Promise<{ result: "created", token: string, id: any } | { result: "bad_name"|"bad_expiry"|"limit" }>}
 */
async function createToken(user, { name, expiresInDays }) {
  const label = String(name || "").trim();
  if (!label || label.length > 60) return { result: "bad_name" };
  if (!EXPIRY_DAYS.includes(Number(expiresInDays))) return { result: "bad_expiry" };
  if ((await ApiToken.countDocuments({ userId: user._id })) >= MAX_TOKENS)
    return { result: "limit" };
  const token = `tw_${crypto.randomBytes(32).toString("base64url")}`;
  const days = Number(expiresInDays);
  const row = await ApiToken.create({
    userId: user._id,
    name: label,
    tokenHash: hash(token),
    prefix: token.slice(0, 10),
    scope: "read",
    sessionVersion: user.sessionVersion,
    expiresAt: days ? new Date(Date.now() + days * DAY_MS) : null,
  });
  return { result: "created", token, id: row._id };
}

/** @param {any} row @param {any} user @param {Date} now */
function statusOf(row, user, now) {
  if (row.sessionVersion !== user.sessionVersion) return "void";
  if (row.expiresAt && row.expiresAt <= now) return "expired";
  return "active";
}

/** The user's tokens, newest first, without hashes. */
async function listTokens(user, now = new Date()) {
  const rows = await ApiToken.find({ userId: user._id }).sort({ createdAt: -1 }).lean();
  return rows.map((r) => ({
    id: String(r._id),
    name: r.name,
    prefix: r.prefix,
    scope: r.scope,
    createdAt: r.createdAt,
    lastUsedAt: r.lastUsedAt || null,
    expiresAt: r.expiresAt || null,
    status: statusOf(r, user, now),
  }));
}

/** @returns {Promise<boolean>} true when the owner's token was deleted */
async function revokeToken(user, id) {
  if (!isValidObjectId(id)) return false;
  const r = await ApiToken.deleteOne({ _id: id, userId: user._id });
  return r.deletedCount === 1;
}

/**
 * Check a presented token.
 * @returns {Promise<{ result: "ok", user: any, token: any, scopes: string[] } | { result: "invalid"|"insufficient_scope" }>}
 */
async function verifyToken(token, now = new Date()) {
  if (typeof token !== "string" || !token.startsWith("tw_") || token.length > 200) {
    return { result: "invalid" };
  }
  const row = await ApiToken.findOne({ tokenHash: hash(token) }).lean();
  if (!row) return { result: "invalid" };
  const user = await User.findById(row.userId);
  if (!user || statusOf(row, user, now) !== "active") return { result: "invalid" };
  if (row.scope !== "read") return { result: "insufficient_scope" };
  if (!row.lastUsedAt || now.getTime() - row.lastUsedAt.getTime() > TOUCH_EVERY_MS) {
    await ApiToken.updateOne({ _id: row._id }, { lastUsedAt: now });
  }
  return { result: "ok", user, token: row, scopes: [row.scope] };
}

module.exports = { createToken, listTokens, revokeToken, verifyToken, EXPIRY_DAYS, MAX_TOKENS };
