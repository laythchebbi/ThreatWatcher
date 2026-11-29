const { Schema, model } = require("mongoose");
const { SEVERITIES } = require("./sighting");

/** A change to a sighting or mention. Alerts are sent for events, never for sightings. */
const eventSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting" },
    mentionId: { type: Schema.Types.ObjectId },
    kind: { type: String, required: true },
    severity: { type: String, enum: SEVERITIES, required: true },
    at: { type: Date, required: true, default: Date.now },
    payload: { type: Schema.Types.Mixed },
    alertedAt: { type: Date },
    // "finance": a supplier-domain event, mailed to the finance contact (services/suppliers).
    // Other alert channels must skip these.
    audience: { type: String, enum: ["finance"] },
    financeAlert: {
      status: { type: String, enum: ["sent", "skipped", "failed"] },
      to: String,
      at: Date,
      attempts: Number,
      error: String,
    },
  },
  { collection: "events" }
);

eventSchema.index({ userId: 1, at: -1 });
eventSchema.index({ domainId: 1, at: -1 });
eventSchema.index({ alertedAt: 1 }, { sparse: true });
eventSchema.index({ audience: 1, alertedAt: 1, at: 1 }, { sparse: true });

module.exports = model("Event", eventSchema);
