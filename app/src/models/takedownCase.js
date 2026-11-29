const { Schema, model } = require("mongoose");

/** Case life: open (reports in flight) → removed (90-day recurrence watch) → closed. */
const CASE_STATES = ["open", "removed", "closed"];
/** Report life: draft (waiting for a human) → sent → acknowledged → removed | refused. */
const REPORT_STATUSES = ["draft", "sent", "acknowledged", "removed", "refused", "discarded"];

const reportSchema = new Schema(
  {
    channel: { type: String, required: true },
    // "api" when the channel's adapter submitted it, "manual" when a person sent the text.
    mode: { type: String, enum: ["api", "manual"], default: "manual" },
    status: { type: String, enum: REPORT_STATUSES, default: "draft" },
    to: { type: String },
    formUrl: { type: String },
    subject: { type: String },
    body: { type: String },
    preparedAt: { type: Date, default: Date.now },
    // Set by the ticker when this report was prepared as a follow-up or an escalation.
    reason: {
      type: String,
      enum: ["first", "follow_up", "refused", "escalation", "reopened", "manual"],
    },
    sentAt: { type: Date },
    acknowledgedAt: { type: Date },
    resolvedAt: { type: Date },
    // Ticker stamp: the follow-up for this report has fired, so it never fires twice.
    followedUpAt: { type: Date },
    externalId: { type: String },
    error: { type: String },
    note: { type: String },
  },
  { _id: true }
);

/** One line of the case timeline. */
const entrySchema = new Schema(
  { at: { type: Date, default: Date.now }, kind: { type: String, required: true }, note: String },
  { _id: false }
);

/**
 * A takedown case for one lookalike. The evidence is copied from the sighting when the case
 * opens so the report text stays stable. `attachments` is where the takedown kit (evidence
 * package, screenshots, abuse contacts from RDAP) hangs its files later.
 */
const takedownCaseSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true },
    lookalike: { type: String, required: true, lowercase: true, trim: true },
    protectedDomain: { type: String, required: true },
    url: { type: String, required: true },
    state: { type: String, enum: CASE_STATES, default: "open" },
    // Contacts in escalation order; `rung` is the one currently being waited on.
    ladder: [{ type: String }],
    rung: { type: Number, default: 0 },
    followUpHours: { type: Number, default: 48, min: 1, max: 720 },
    detectedAt: { type: Date },
    openedAt: { type: Date, default: Date.now },
    firstReportAt: { type: Date },
    removedAt: { type: Date },
    recurrenceUntil: { type: Date },
    closedAt: { type: Date },
    closedReason: { type: String },
    recurrences: { type: Number, default: 0 },
    removals: [
      { _id: false, at: Date, hours: Number, reopenedAt: Date, resolves: Boolean, status: Number },
    ],
    evidence: {
      registrar: String,
      registeredAt: Date,
      a: [{ type: String }],
      ns: [{ type: String }],
      mx: [{ type: String }],
      certIssuer: String,
      certNotBefore: Date,
      pageStatus: Number,
      pageTitle: String,
      finalHost: String,
      hasPasswordForm: Boolean,
      brandTermFound: Boolean,
      similarity: Number,
      firstSeenAt: Date,
    },
    attachments: [
      {
        _id: false,
        kind: String,
        label: String,
        ref: String,
        at: { type: Date, default: Date.now },
      },
    ],
    reports: [reportSchema],
    timeline: [entrySchema],
  },
  { timestamps: true, collection: "takedown_cases" }
);

takedownCaseSchema.index({ userId: 1, state: 1 });
takedownCaseSchema.index({ sightingId: 1 });
takedownCaseSchema.index({ state: 1, recurrenceUntil: 1 });

module.exports = model("TakedownCase", takedownCaseSchema);
module.exports.CASE_STATES = CASE_STATES;
module.exports.REPORT_STATUSES = REPORT_STATUSES;
