const crypto = require("node:crypto");
const dnsPromises = require("node:dns/promises");
const { isValidObjectId } = require("mongoose");
const FreeScanClaim = require("../../models/freeScanClaim");
const { LIMITS } = require("./limits");

const PREFIX = "threat-watcher-verify=";

/** The apex TXT value the visitor publishes. */
const txtRecord = (token) => `${PREFIX}${token}`;

/**
 * @param {string} domain
 * @param {{ now?: () => Date }} [opts]
 */
async function createClaim(domain, { now = () => new Date() } = {}) {
  const at = now();
  return FreeScanClaim.create({
    domain,
    token: crypto.randomBytes(16).toString("hex"),
    expiresAt: new Date(at.getTime() + LIMITS.claimMs),
  });
}

async function liveClaim(id, domain, at) {
  if (typeof id !== "string" || !isValidObjectId(id)) return null;
  const claim = await FreeScanClaim.findById(id);
  if (!claim || claim.domain !== domain || claim.expiresAt.getTime() <= at.getTime()) return null;
  return claim;
}

/**
 * Look for the claim's record at the apex. On a match the claim is verified for 7 days.
 * @param {string} id claim id from the visitor's session
 * @param {string} domain
 * @param {{ resolver?: any, now?: () => Date }} [opts]
 * @returns {Promise<{ ok: true } | { error: "no_claim" | "not_in_dns" }>}
 */
async function checkClaim(id, domain, { resolver = dnsPromises, now = () => new Date() } = {}) {
  const at = now();
  const claim = await liveClaim(id, domain, at);
  if (!claim) return { error: "no_claim" };
  let records = [];
  try {
    records = (await resolver.resolveTxt(domain)).map((parts) => parts.join("").trim());
  } catch {
    records = [];
  }
  if (!records.includes(txtRecord(claim.token))) return { error: "not_in_dns" };
  claim.verifiedAt = at;
  claim.expiresAt = new Date(at.getTime() + LIMITS.verifiedMs);
  await claim.save();
  return { ok: true };
}

/**
 * @param {unknown} id
 * @param {string} domain
 * @param {{ now?: () => Date }} [opts]
 */
async function isVerified(id, domain, { now = () => new Date() } = {}) {
  const claim = await liveClaim(id, domain, now());
  return Boolean(claim && claim.verifiedAt);
}

/** The claim a session holds for a domain, if any. */
async function claimFor(id, domain, { now = () => new Date() } = {}) {
  return liveClaim(id, domain, now());
}

module.exports = { createClaim, checkClaim, isVerified, claimFor, txtRecord };
