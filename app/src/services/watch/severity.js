const crypto = require("node:crypto");

const LEVELS = ["low", "medium", "high", "critical"];

/** Base severity per event kind (spec 7.3, Plan 1 subset). */
const BASE = {
  new_lookalike: "low",
  dns_live: "medium",
  mx_live: "medium",
  infra_changed: "medium",
  gone: "low",
  cert_issued: "medium",
  page_live: "high",
  page_mimics_login: "critical",
  page_clickfix: "critical",
  posture_weak: "low",
  leak_mention: "medium",
  mail_ready: "high",
};

function bump(level, steps = 1) {
  const i = Math.max(0, LEVELS.indexOf(level));
  return LEVELS[Math.min(LEVELS.length - 1, i + steps)];
}

function compare(a, b) {
  return LEVELS.indexOf(a) - LEVELS.indexOf(b);
}

/**
 * Severity of an event on a sighting: base, +1 for punycode or substring
 * match, +1 when the lookalike can do mail (MX, or the mail-ready signals)
 * except for mx_live and mail_ready, the events that report it. mail_ready
 * takes +1 more when its tenant is shared with another lookalike
 * (`ctx.campaignSize` >= 2).
 * @param {string} kind
 * @param {any} sighting
 * @param {{ campaignSize?: number }} [ctx]
 */
function eventSeverity(kind, sighting, ctx = {}) {
  let level = BASE[kind] || "low";
  if (kind === "cert_issued") {
    // One bump when the name resolves or looks like the brand; auto-issued
    // certificates on parked names are not "high" (spec 7.3).
    if (sighting.dns?.resolves || sighting.punycode || sighting.substring) level = bump(level);
    return level;
  }
  if (sighting.punycode || sighting.substring) level = bump(level);
  if (kind === "mail_ready") {
    if ((ctx.campaignSize || 0) >= 2) level = bump(level);
    return level;
  }
  const canMail = sighting.dns?.mx?.length || sighting.mail?.ready;
  if (kind !== "mx_live" && canMail) level = bump(level);
  return level;
}

/** Stable fingerprint of a mention excerpt: a changed hash is a changed mention. */
const hashExcerpt = (excerpt) => crypto.createHash("sha256").update(String(excerpt)).digest("hex");

module.exports = { LEVELS, BASE, bump, compare, eventSeverity, hashExcerpt };
