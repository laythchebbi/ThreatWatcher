const { Schema, model } = require("mongoose");

/** Per-account blocking settings: partner list, warning period, Defender tenant, TABL feed. */
const blockConfigSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    partners: [{ type: String, lowercase: true, trim: true }],
    warnHours: { type: Number, default: 24, min: 1, max: 72 },
    defender: {
      enabled: { type: Boolean, default: false },
      // Only ever set from a verified admin sign-in of that tenant (services/blocking/entra.js).
      tenantId: { type: String, trim: true },
      boundAt: { type: Date },
      checkedAt: { type: Date },
      lastError: { type: String },
    },
    feed: {
      tokenHash: { type: String },
      createdAt: { type: Date },
      lastPulledAt: { type: Date },
    },
  },
  { timestamps: true, collection: "blockconfigs" }
);

blockConfigSchema.index({ "feed.tokenHash": 1 }, { sparse: true });
// One account per Defender tenant.
blockConfigSchema.index(
  { "defender.tenantId": 1 },
  { unique: true, partialFilterExpression: { "defender.tenantId": { $exists: true } } }
);

module.exports = model("BlockConfig", blockConfigSchema);
