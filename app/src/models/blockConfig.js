const { Schema, model } = require("mongoose");

/** Per-account blocking settings: partner list, warning period, Defender tenant, TABL feed. */
const blockConfigSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    partners: [{ type: String, lowercase: true, trim: true }],
    warnHours: { type: Number, default: 24, min: 0, max: 72 },
    defender: {
      enabled: { type: Boolean, default: false },
      tenantId: { type: String, trim: true },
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

module.exports = model("BlockConfig", blockConfigSchema);
