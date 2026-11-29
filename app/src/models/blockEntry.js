const { Schema, model } = require("mongoose");

const STATUSES = ["pending", "active", "removed"];

/**
 * One confirmed lookalike blocked (or about to be) in the customer's Microsoft 365.
 * `pending` during the warning period, `active` in Defender and the TABL feed, `removed` after
 * cancel, remove, expiry or cleanup. Rows are kept after removal for the audit trail.
 */
const blockEntrySchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true },
    host: { type: String, required: true, lowercase: true, trim: true },
    // Optional phishing page on the host; becomes a Defender Url indicator.
    url: { type: String },
    severity: { type: String },
    status: { type: String, enum: STATUSES, default: "pending", required: true },
    // Set to `host` while pending or active, unset on removal: one live entry per host.
    liveHost: { type: String },
    confirmedAt: { type: Date, required: true },
    activateAt: { type: Date, required: true },
    activatedAt: { type: Date },
    expiresAt: { type: Date, required: true },
    removedAt: { type: Date },
    // cancelled | removed | expired | sighting_closed | guard:<reason>
    removedReason: { type: String },
    defender: {
      // True from the first successful push until the indicators are deleted or withdrawn.
      live: { type: Boolean },
      // Tenant the indicators were pushed to; deletes go there.
      tenantId: { type: String },
      domainIndicatorId: { type: String },
      urlIndicatorId: { type: String },
      pushedAt: { type: Date },
      // Expiry Defender last received; a renewal re-pushes when it differs.
      pushedExpiresAt: { type: Date },
      deletedAt: { type: Date },
      lastAttemptAt: { type: Date },
      error: { type: String },
    },
  },
  { timestamps: true, collection: "blockentries" }
);

blockEntrySchema.index({ userId: 1, status: 1 });
blockEntrySchema.index(
  { userId: 1, liveHost: 1 },
  { unique: true, partialFilterExpression: { liveHost: { $exists: true } } }
);
blockEntrySchema.index({ status: 1, activateAt: 1 });
blockEntrySchema.index({ status: 1, expiresAt: 1 });
blockEntrySchema.index(
  { "defender.live": 1, status: 1 },
  { partialFilterExpression: { "defender.live": true } }
);

module.exports = model("BlockEntry", blockEntrySchema);
module.exports.STATUSES = STATUSES;
