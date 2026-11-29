const { Schema, model } = require("mongoose");

/** One foreign host that loaded a clone beacon, with its counts and alert state. */
const beaconHitSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    beaconId: { type: Schema.Types.ObjectId, ref: "Beacon", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    host: { type: String, required: true, lowercase: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting" },
    // True when the beacon opened the sighting (Allow this host may then dismiss it).
    createdSighting: { type: Boolean, default: false },
    firstSeenAt: { type: Date, required: true },
    lastSeenAt: { type: Date, required: true },
    hits: { type: Number, default: 0 },
    // Loads carrying Sec-Fetch-Dest (current browsers send it; plain curl does not).
    browserHits: { type: Number, default: 0 },
    // Last time an alert was raised or suppressed for this host, and the count then.
    lastAlertAt: { type: Date },
    hitsAtLastAlert: { type: Number, default: 0 },
    lastReferrer: { type: String },
  },
  { collection: "beaconhits" }
);

beaconHitSchema.index({ beaconId: 1, host: 1 }, { unique: true });
beaconHitSchema.index({ userId: 1 });

module.exports = model("BeaconHit", beaconHitSchema);
