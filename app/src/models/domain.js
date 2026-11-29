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
    // Own-domain integrity watch (services/watch/integrity): last snapshot, the expiry
    // warning window, and retired domains watched for re-registration.
    integrity: {
      checkedAt: Date,
      rdap: {
        registrar: String,
        registeredAt: Date,
        expiresAt: Date,
        statuses: [{ type: String }],
        ns: [{ type: String }],
        dnssec: Boolean,
        fetchedAt: Date,
      },
      ns: [{ type: String }],
      lame: [{ _id: false, host: String, reason: String }],
      chain: [
        {
          _id: false,
          base: String,
          state: { type: String, enum: ["free", "registered", "unknown"] },
          checkedAt: Date,
          hosts: [{ _id: false, host: String, via: String }],
        },
      ],
      caa: { at: String, issue: [{ type: String }], issuewild: [{ type: String }] },
      certCursor: String,
      certsCheckedAt: Date,
      alertedCerts: [{ type: String }],
      expiryStage: String,
      findings: [{ type: String }],
    },
    integrityExpiryDays: { type: Number, default: 30, min: 1, max: 365 },
    retiredDomains: [
      {
        _id: false,
        name: { type: String, lowercase: true, trim: true, required: true },
        addedAt: { type: Date, default: Date.now },
        state: { type: String, enum: ["free", "registered", "unknown"], default: "unknown" },
        registrar: String,
        registeredAt: Date,
        checkedAt: Date,
      },
    ],
    // "supplier": a key supplier's domain, watched for lookalikes only. Not the customer's own:
    // no case number, no posture, no leak sources; alerts go to the finance contact.
    kind: { type: String, enum: ["own", "supplier"], default: "own" },
    supplierName: { type: String, trim: true },
  },
  { timestamps: true, collection: "domains" }
);

domainSchema.index({ userId: 1, name: 1 }, { unique: true });
domainSchema.index({ nextWatchAt: 1 });

module.exports = model("Domain", domainSchema);
