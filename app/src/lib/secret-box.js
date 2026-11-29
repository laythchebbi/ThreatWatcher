const crypto = require("node:crypto");
const { env } = require("../config");

/**
 * Seal a third-party secret (for example a customer's app registration secret) for storage.
 * AES-256-GCM under a key derived from SESSION_PASSWORD with HKDF; the purpose label keeps
 * keys for different uses apart. Rotating SESSION_PASSWORD makes old boxes unreadable, and
 * callers then ask the user for the secret again.
 * Format: v1.<iv>.<tag>.<ciphertext>, each part base64url.
 */

function keyFor(purpose) {
  return Buffer.from(
    crypto.hkdfSync("sha256", env.SESSION_PASSWORD, "threat-watcher-secret-box", purpose, 32)
  );
}

/** @param {string} plain @param {string} purpose */
function seal(plain, purpose) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyFor(purpose), iv);
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ["v1", iv, tag, ct]
    .map((p) => (typeof p === "string" ? p : p.toString("base64url")))
    .join(".");
}

/** @param {string} box @param {string} purpose @returns {string} throws when it cannot open */
function open(box, purpose) {
  const parts = String(box || "").split(".");
  if (parts.length !== 4 || parts[0] !== "v1") throw new Error("secret box: bad format");
  const [iv, tag, ct] = parts.slice(1).map((p) => Buffer.from(p, "base64url"));
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyFor(purpose), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
}

module.exports = { seal, open };
