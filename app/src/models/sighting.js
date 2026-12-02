const { Schema, model } = require("mongoose");

const SEVERITIES = ["low", "medium", "high", "critical"];
const STATES = ["open", "dismissed", "ignored"];

/** One lookalike domain as currently known for one protected domain. */
const sightingSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    lookalike: { type: String, required: true, lowercase: true, trim: true },
    firstSeenAt: { type: Date, default: Date.now },
    lastSeenAt: { type: Date, default: Date.now },
    baseline: { type: Boolean, default: false },
    inactive: { type: Boolean, default: false },
    dnsMisses: { type: Number, default: 0 },
    dns: {
      resolves: { type: Boolean, default: false },
      a: [{ type: String }],
      mx: [{ type: String }],
      ns: [{ type: String }],
    },
    infra: {
      parked: { type: Boolean, default: false },
      cdn: { type: Boolean, default: false },
    },
    rdap: {
      registeredAt: Date,
      registrar: String,
      ns: [{ type: String }],
      defensive: { type: Boolean, default: false },
      fetchedAt: Date,
    },
    cert: {
      firstIssuedAt: Date,
      issuer: String,
      notBefore: Date,
      lastSeenAt: Date,
      tbs: String,
      fingerprint256: String,
      spki: String,
    },
    http: {
      status: Number,
      title: String,
      finalHost: String,
      redirects: [{ type: String }],
      headers: { type: Schema.Types.Mixed },
      hasPasswordForm: { type: Boolean, default: false },
      brandTermFound: { type: Boolean, default: false },
      similarity: Number,
      truncated: Boolean,
      // Phone numbers, IBANs, WhatsApp and Telegram contacts on the page (feature #18).
      contacts: [
        {
          _id: false,
          kind: { type: String, enum: ["iban", "phone", "whatsapp", "telegram"] },
          value: String,
        },
      ],
      fetchedAt: Date,
      error: String,
      clickfix: { found: Boolean, signals: [{ type: String }], evidence: [{ type: String }] },
    },
    // Mail-ready signals (spec 2026-11-29-mail-ready-signals-design.md).
    mail: {
      checkedAt: Date,
      ready: Boolean,
      ownTenant: Boolean,
      providers: [{ type: String }],
      spf: {
        present: Boolean,
        nullPolicy: Boolean,
        providers: [{ type: String }],
        includes: [{ type: String }],
      },
      dmarc: { present: Boolean, policy: String },
      dkim: { selectors: [{ type: String }], providers: [{ type: String }] },
      verifications: [{ type: String }],
      m365: { tenantId: String, region: String, error: String, skipped: Boolean },
    },
    ml: { label: { type: Number, default: null }, score: { type: Number, default: null } },
    similarity: { type: Number, min: 0, max: 1 },
    punycode: { type: Boolean, default: false },
    substring: { type: Boolean, default: false },
    // Brand as a subdomain of someone else's domain (feature #16): acme.sso.guide.
    brandSubdomain: {
      registered: String,
      label: String,
      words: { type: [String], default: undefined },
      categories: { type: [String], default: undefined },
      score: Number,
    },
    severity: { type: String, enum: SEVERITIES, default: "low" },
    state: { type: String, enum: STATES, default: "open" },
    dismissedAtSeverity: { type: String, enum: SEVERITIES },
    // Set when a triage rule or the owned/partner list hid the sighting (state "ignored").
    suppressed: {
      by: { type: String, enum: ["rule", "owned", "partner"] },
      ruleId: { type: Schema.Types.ObjectId },
      value: String,
      at: Date,
    },
    // Named by an AI assistant in the weekly AI watch (services/aiwatch/run.js).
    aiWatch: {
      firstSeenAt: Date,
      lastSeenAt: Date,
      providers: { type: [String], default: undefined },
      questions: { type: [String], default: undefined },
    },
  },
  { timestamps: true, collection: "sightings" }
);

sightingSchema.index({ domainId: 1, lookalike: 1 }, { unique: true });
sightingSchema.index({ userId: 1, state: 1 });
sightingSchema.index(
  { userId: 1, "mail.m365.tenantId": 1 },
  { partialFilterExpression: { "mail.m365.tenantId": { $type: "string" } } }
);

module.exports = model("Sighting", sightingSchema);
module.exports.SEVERITIES = SEVERITIES;
module.exports.STATES = STATES;
