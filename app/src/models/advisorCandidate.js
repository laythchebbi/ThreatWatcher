const { Schema, model } = require("mongoose");

/**
 * A name nobody has registered yet that is worth a look for defensive registration (feature #14,
 * the registration advisor, reads these). Written only through services/advisor/intake.js.
 * `sources` says who found it ("ai-answer": an AI assistant named it); `detail` holds per-source
 * facts under the source key.
 */
const advisorCandidateSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    name: { type: String, required: true, lowercase: true, trim: true },
    sources: [{ type: String }],
    firstSeenAt: { type: Date, required: true },
    lastSeenAt: { type: Date, required: true },
    seenCount: { type: Number, default: 0 },
    // Set when a later check found the name registered; the advisor then drops or flags it.
    registeredSeenAt: { type: Date, default: null },
    detail: { type: Schema.Types.Mixed, default: {} },
  },
  { timestamps: true, collection: "advisor_candidates" }
);

advisorCandidateSchema.index({ domainId: 1, name: 1 }, { unique: true });
advisorCandidateSchema.index({ userId: 1, lastSeenAt: -1 });

module.exports = model("AdvisorCandidate", advisorCandidateSchema);
