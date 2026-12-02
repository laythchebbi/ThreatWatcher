const { Schema, model } = require("mongoose");

/** Common state of one vendor connection. Secrets are sealed (services/dnsfilter/secrets.js). */
const conn = {
  connectedAt: Date,
  // Set by Disconnect: the tick removes what we pushed, then forgets the credentials.
  disconnecting: { type: Boolean, default: false },
  pausedUntil: Date,
  lastError: String,
  lastOkAt: Date,
};

/** One row per account: DNS-filter settings, partner list, feed token and vendor connections. */
const configSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    partners: [{ type: String, lowercase: true, trim: true }],
    warnHours: { type: Number, default: 24, min: 0, max: 72 },
    days: { type: Number, default: 30, min: 1, max: 90 },
    feedTokenHash: String,
    feedTokenAt: Date,
    lastPull: { rpz: Date, windows: Date },
    cloudflare: { accountId: String, listId: String, token: String, ...conn },
    umbrella: { listId: String, apiKey: String, apiSecret: String, ...conn },
    nextdns: { profile: String, apiKey: String, ...conn },
    // Set when the account is deleted; jobs.js purges the row once vendor lists are clean.
    accountDeletedAt: Date,
  },
  { timestamps: true, collection: "dnsfilterconfigs" }
);

configSchema.index({ feedTokenHash: 1 }, { sparse: true });

module.exports = model("DnsFilterConfig", configSchema);
