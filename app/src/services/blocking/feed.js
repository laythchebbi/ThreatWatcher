const crypto = require("node:crypto");
const fs = require("node:fs");

/**
 * Signed Tenant Allow/Block List feed (spec "Feed and signature"). The signature is
 * RSASSA-PKCS1-v1_5 SHA-256 over the exact payload bytes, which travel base64-encoded so the
 * PowerShell side verifies what it parses without any JSON canonicalisation. RSA, not Ed25519,
 * because Windows PowerShell 5.1 (.NET Framework) has no Ed25519.
 */

const FEED_TTL_MS = 72 * 3600_000;
const MIN_BITS = 2048;

/** @returns {crypto.KeyObject | null} the private key from a PEM file, or null when unset */
function loadKey(file) {
  if (!file) return null;
  const key = crypto.createPrivateKey(fs.readFileSync(file));
  if (key.asymmetricKeyType !== "rsa") throw new Error("The feed signing key must be RSA");
  const bits = key.asymmetricKeyDetails?.modulusLength || 0;
  if (bits < MIN_BITS) throw new Error(`The feed signing key must be at least ${MIN_BITS} bits`);
  return key;
}

/** First 16 hex of SHA-256 over the SubjectPublicKeyInfo DER. */
function keyId(publicKey) {
  const der = publicKey.export({ type: "spki", format: "der" });
  return crypto.createHash("sha256").update(der).digest("hex").slice(0, 16);
}

/** The public half as { kid, n, e } (base64url), the form the script's config pins. */
function publicJwk(privateKey) {
  const pub = crypto.createPublicKey(privateKey);
  const jwk = /** @type {{ n: string, e: string }} */ (pub.export({ format: "jwk" }));
  return { kid: keyId(pub), n: jwk.n, e: jwk.e };
}

/**
 * @param {{ account: string, entries: Array<{ _id: any, host: string, status: string, expiresAt: Date, domainName?: string }>, protectedDomains: string[], now: Date }} input
 */
function buildPayload({ account, entries, protectedDomains, now }) {
  const rows = [];
  for (const e of entries) {
    if (e.status !== "active" || new Date(e.expiresAt) <= now) continue;
    const id = String(e._id);
    const expiresAt = new Date(e.expiresAt).toISOString();
    const notes = `TW ${id}: lookalike of ${e.domainName || "a watched domain"}`.slice(0, 100);
    // A sender entry does not cover subdomains, so *.host is a second one. A URL block entry
    // without wildcards matches the host, its subdomains and every path, and also another
    // site's URL that carries the host in its path or query (Microsoft Learn's examples).
    rows.push({ id: `${id}:s`, listType: "Sender", value: e.host, expiresAt, notes });
    rows.push({ id: `${id}:w`, listType: "Sender", value: `*.${e.host}`, expiresAt, notes });
    rows.push({ id: `${id}:u`, listType: "Url", value: e.host, expiresAt, notes });
  }
  return {
    v: 1,
    account: String(account),
    generatedAt: now.toISOString(),
    notAfter: new Date(now.getTime() + FEED_TTL_MS).toISOString(),
    protected: [...protectedDomains],
    entries: rows,
  };
}

/** The response body: payload bytes plus their signature. */
function signFeed(payload, privateKey) {
  const bytes = Buffer.from(JSON.stringify(payload), "utf8");
  const sig = crypto.sign("sha256", bytes, {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  });
  return {
    v: 1,
    alg: "RS256",
    kid: keyId(crypto.createPublicKey(privateKey)),
    payload: bytes.toString("base64"),
    sig: sig.toString("base64"),
  };
}

/** The payload if `body` is signed by the key in `jwk`, else null. Mirrors the script. */
function verifyFeed(body, jwk) {
  if (!body || body.v !== 1 || body.alg !== "RS256" || body.kid !== jwk.kid) return null;
  const pub = crypto.createPublicKey({ key: { kty: "RSA", n: jwk.n, e: jwk.e }, format: "jwk" });
  const bytes = Buffer.from(String(body.payload), "base64");
  const ok = crypto.verify(
    "sha256",
    bytes,
    { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING },
    Buffer.from(String(body.sig), "base64")
  );
  if (!ok) return null;
  return JSON.parse(bytes.toString("utf8"));
}

let cachedKey;

/** The operator's signing key from BLOCK_FEED_KEY_FILE, loaded once; null when unset. */
function signingKey() {
  if (cachedKey === undefined) {
    const { get } = require("./config");
    cachedKey = loadKey(get().BLOCK_FEED_KEY_FILE);
  }
  return cachedKey;
}

module.exports = {
  signingKey,
  loadKey,
  publicJwk,
  keyId,
  buildPayload,
  signFeed,
  verifyFeed,
  FEED_TTL_MS,
};
