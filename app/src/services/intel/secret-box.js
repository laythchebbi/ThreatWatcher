const crypto = require("crypto");
const { env } = require("../../config");

/**
 * AES-256-GCM for secrets the app must send back out (the Sentinel client
 * secret). Key from HKDF over SESSION_PASSWORD, so no new env var; rotating
 * SESSION_PASSWORD makes stored secrets unreadable and the page asks again.
 * Format: v1.<iv>.<tag>.<ciphertext>, each base64url.
 */

const INFO = "tw-intel-secret-v1";
let key;

function getKey() {
  key ||= Buffer.from(crypto.hkdfSync("sha256", env.SESSION_PASSWORD, "threat-watcher", INFO, 32));
  return key;
}

/** @param {string} text */
function seal(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getKey(), iv);
  const ct = Buffer.concat([cipher.update(String(text), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ["v1", iv, tag, ct]
    .map((p) => (typeof p === "string" ? p : p.toString("base64url")))
    .join(".");
}

/**
 * @param {string|undefined|null} sealed
 * @returns {string|null} the clear text, or null if missing, malformed or tampered with
 */
function open(sealed) {
  if (typeof sealed !== "string") return null;
  const parts = sealed.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return null;
  try {
    const [iv, tag, ct] = parts.slice(1).map((p) => Buffer.from(p, "base64url"));
    const decipher = crypto.createDecipheriv("aes-256-gcm", getKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

module.exports = { seal, open };
