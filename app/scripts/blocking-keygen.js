// Writes the RSA key that signs the Tenant Allow/Block List feed.
// Usage: npm -w app run blocking:keygen -- /etc/threat-watcher/feed-signing.pem
// Then set BLOCK_FEED_KEY_FILE to that path. Keep the file readable by the app user only.
const crypto = require("node:crypto");
const fs = require("node:fs");

const out = process.argv[2];
if (!out) {
  console.error("Usage: node scripts/blocking-keygen.js <output.pem>");
  process.exit(1);
}
if (fs.existsSync(out)) {
  console.error(`${out} exists; refusing to overwrite a signing key that scripts may already pin.`);
  process.exit(1);
}
const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
fs.writeFileSync(out, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
const der = crypto.createPublicKey(privateKey).export({ type: "spki", format: "der" });
const kid = crypto.createHash("sha256").update(der).digest("hex").slice(0, 16);
console.log(`Wrote ${out} (RSA 3072). Key ID ${kid}.`);
