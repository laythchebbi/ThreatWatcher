const { Schema, model } = require("mongoose");

const STATES = ["pending", "active", "removing", "removed", "cancelled"];
const LIVE = ["pending", "active", "removing"];
const TARGET_KINDS = ["cloudflare", "umbrella", "nextdns"];
const TARGET_STATES = ["pending", "pushed", "preexisting", "failed", "removing", "removed"];

/** Where one entry stands in one vendor API. Feeds (RPZ, Windows) read the entry itself. */
const targetSchema = new Schema(
  {
    kind: { type: String, enum: TARGET_KINDS, required: true },
    state: { type: String, enum: TARGET_STATES, default: "pending" },
    attempts: { type: Number, default: 0 },
    lastTryAt: Date,
    pushedAt: Date,
    removedAt: Date,
    error: String,
  },
  { _id: false }
);

/**
 * One confirmed lookalike blocked in the customer's DNS filters (spec
 * 2026-11-29-dns-filter-design.md). `liveKey` holds the host while the entry is pending, active
 * or being removed, so the partial unique index allows one live entry per host per account.
 */
const entrySchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    host: { type: String, required: true, lowercase: true, trim: true },
    state: { type: String, enum: STATES, default: "pending" },
    liveKey: { type: String },
    days: { type: Number, required: true, min: 1, max: 90 },
    activatesAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
    activatedAt: Date,
    // When the entry left the active set (feeds stop listing it); drives the RPZ serial.
    endedAt: Date,
    removedAt: Date,
    cancelledAt: Date,
    endReason: String,
    targets: { type: [targetSchema], default: [] },
  },
  { timestamps: true, collection: "dnsfilterentries" }
);

entrySchema.index(
  { userId: 1, liveKey: 1 },
  { unique: true, partialFilterExpression: { liveKey: { $exists: true } } }
);
entrySchema.index({ state: 1, activatesAt: 1 });
entrySchema.index({ userId: 1, state: 1 });

module.exports = model("DnsFilterEntry", entrySchema);
module.exports.STATES = STATES;
module.exports.LIVE = LIVE;
module.exports.TARGET_KINDS = TARGET_KINDS;
