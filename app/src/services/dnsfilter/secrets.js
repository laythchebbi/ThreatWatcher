const crypto = require("node:crypto");
const { env } = require("../../config");

/**
 * Vendor API credentials at rest: AES-256-GCM under a key derived from SESSION_PASSWORD
 * (HKDF-SHA256, label below). Format `v1.<iv>.<tag>.<ciphertext>`, base64url parts.
 * F04 has a similar lib/secret-box.js; keep one of the two after the merge.
 */
const LABEL = "threat-watcher/dnsfilter";

let key = null;
function getKey() {
  key ||= Buffer.from(crypto.hkdfSync("sha256", env.SESSION_PASSWORD, Buffer.alloc(0), LABEL, 32));
  return key;
}

const b64 = (buf) => buf.toString("base64url");

/** @param {string} plain */
function seal(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getKey(), iv);
  const ct = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  return ["v1", b64(iv), b64(cipher.getAuthTag()), b64(ct)].join(".");
}

/** @param {string | undefined | null} sealed @returns {string | null} */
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

/** A feed token: 32 random bytes. Only its hash is stored. */
const newToken = () => b64(crypto.randomBytes(32));

/** @param {string} token */
const hashToken = (token) => crypto.createHash("sha256").update(String(token)).digest("hex");

module.exports = { seal, open, newToken, hashToken };
