const { Schema, model } = require("mongoose");

/**
 * A visitor's claim on a scanned domain, proven by an apex TXT record
 * `threat-watcher-verify=<token>`. The claim id lives in the visitor's sealed session; the
 * token alone (public once it is in DNS) shows nothing.
 */
const freeScanClaimSchema = new Schema(
  {
    domain: { type: String, required: true, lowercase: true, trim: true },
    token: { type: String, required: true },
    verifiedAt: { type: Date, default: null },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true, collection: "free_scan_claims" }
);

freeScanClaimSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = model("FreeScanClaim", freeScanClaimSchema);
