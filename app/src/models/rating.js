const { Schema, model } = require("mongoose");

const LABELS = ["confirmed", "dismissed"];

/** Reason codes per label, with the words the page shows. */
const REASONS = {
  confirmed: {
    phishing: "Phishing or credential theft",
    brand_abuse: "Brand abuse",
    mail_fraud: "Mail fraud or BEC",
    other_threat: "Other threat",
  },
  dismissed: {
    partner: "A partner's domain",
    vendor: "Our marketing or ad firm",
    owned: "We own it",
    defensive: "Defensive registration",
    unrelated: "Unrelated business",
    parked: "Parked, no risk",
    other: "Other",
  },
};

/**
 * The customer's verdict on one sighting, with the features as they were when they rated it,
 * so the model can be retrained after the sighting changes or is deleted.
 */
const ratingSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true, unique: true },
    lookalike: { type: String, required: true, lowercase: true, trim: true },
    label: { type: String, enum: LABELS, required: true },
    reason: { type: String, required: true },
    features: { type: Schema.Types.Mixed, default: {} },
    at: { type: Date, default: Date.now },
  },
  { collection: "ratings" }
);

ratingSchema.index({ userId: 1, at: -1 });

module.exports = model("Rating", ratingSchema);
module.exports.LABELS = LABELS;
module.exports.REASONS = REASONS;
