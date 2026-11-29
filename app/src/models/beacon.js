const { Schema, model } = require("mongoose");

/**
 * Clone beacon for one protected domain (spec 2026-11-29-clone-beacon-design.md).
 * The token sits in the customer's public HTML, so it identifies the beacon but is not a
 * secret; it is stored as is so the settings page can show the snippet again.
 */
const beaconSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true, unique: true },
    token: { type: String, required: true, unique: true },
    allowedHosts: [{ type: String, lowercase: true, trim: true }],
    rotatedAt: { type: Date },
    stats: {
      allowed: { type: Number, default: 0 },
      noReferrer: { type: Number, default: 0 },
      local: { type: Number, default: 0 },
      benign: { type: Number, default: 0 },
      foreign: { type: Number, default: 0 },
      lastAllowedAt: Date,
      lastNoReferrerAt: Date,
      lastForeignAt: Date,
    },
    // New foreign hosts opened today (UTC), for the daily cap and its one flood event.
    newHosts: { day: String, count: { type: Number, default: 0 }, floodDay: String },
  },
  { timestamps: true, collection: "beacons" }
);

beaconSchema.index({ userId: 1 });

module.exports = model("Beacon", beaconSchema);
