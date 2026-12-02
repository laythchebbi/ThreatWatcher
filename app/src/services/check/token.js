// Form token for the check page's report button, and the keyed hash that stands in for the
// reporter's IP. Both use a key derived from SESSION_PASSWORD with their own HKDF labels.
const crypto = require("node:crypto");
const { env } = require("../../config");

const TTL_MS = 60 * 60 * 1000;

/** @param {string} label */
function derive(label) {
  return Buffer.from(crypto.hkdfSync("sha256", env.SESSION_PASSWORD, "", label, 32));
}
const FORM_KEY = derive("threat-watcher check-page report-token");
const IP_KEY = derive("threat-watcher check-page ip-key");

function mac(slug, value, issuedAt) {
  return crypto
    .createHmac("sha256", FORM_KEY)
    .update(`${slug}\n${issuedAt}\n${value}`)
    .digest("hex");
}

/** A token binding this page and this checked value to the time it was issued. */
function issue(slug, value, now = Date.now()) {
  return `${now}.${mac(slug, value, now)}`;
}

/**
 * @param {string} slug @param {string} value @param {unknown} token
 * @returns {"ok"|"bad"|"expired"}
 */
function verify(slug, value, token, now = Date.now()) {
  const m = typeof token === "string" ? token.match(/^(\d{1,15})\.([0-9a-f]{64})$/) : null;
  if (!m) return "bad";
  const issuedAt = Number(m[1]);
  const want = Buffer.from(mac(slug, value, issuedAt), "hex");
  if (!crypto.timingSafeEqual(want, Buffer.from(m[2], "hex"))) return "bad";
  if (issuedAt > now + 60 * 1000 || now - issuedAt > TTL_MS) return "expired";
  return "ok";
}

/** @param {string} ip */
function ipKey(ip) {
  return crypto.createHmac("sha256", IP_KEY).update(String(ip)).digest("hex");
}

module.exports = { issue, verify, ipKey, TTL_MS };
