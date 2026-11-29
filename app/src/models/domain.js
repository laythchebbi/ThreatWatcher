const { Schema, model } = require("mongoose");

/** A protected domain. The scheduler claims rows by nextWatchAt / watchingSince. */
const domainSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    name: { type: String, required: true, lowercase: true, trim: true },
    terms: [{ type: String, trim: true }],
    lastWatchedAt: { type: Date },
    nextWatchAt: { type: Date, default: Date.now },
    watchingSince: { type: Date, default: null },
    lastPermutation: [{ type: String }],
    certCursor: { type: String, default: null },
    ownRdap: { registrar: String, ns: [{ type: String }], fetchedAt: Date },
    dkimSelector: { type: String, trim: true },
    hibp: { apiKey: String, lastBreachSeen: String, checkedAt: Date, error: String },
    posture: {
      checkedAt: Date,
      spf: { present: Boolean, policy: String, lookups: Number },
      dmarc: { present: Boolean, policy: String, rua: String },
      dkim: { selectorsFound: [{ type: String }] },
      grade: { type: String, enum: ["A", "B", "C", "D", "F"] },
      findings: [{ type: String }],
    },
    // Direct Send exposure (services/watch/direct-send.js), weekly.
    directSend: {
      checkedAt: Date,
      status: { type: String, enum: ["exposed", "clear", "unknown"] },
      mx: { type: [{ type: String }], default: undefined },
      mxMicrosoft: { type: Boolean, default: null },
      tenant: {
        state: { type: String, enum: ["tenant", "none", "unknown"] },
        tenantId: String,
        cloud: String,
        regionScope: String,
        error: String,
      },
      dmarc: { policy: String, pct: Number },
      reasons: [{ type: String }],
    },
    baselineDoneAt: { type: Date, default: null },
    // Stable case number ("TARGET 03") from the owner's counter; never reused.
    target: { type: Number },
  },
  { timestamps: true, collection: "domains" }
);

domainSchema.index({ userId: 1, name: 1 }, { unique: true });
domainSchema.index({ nextWatchAt: 1 });

module.exports = model("Domain", domainSchema);
