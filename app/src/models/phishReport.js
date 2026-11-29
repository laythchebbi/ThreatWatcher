const { Schema, model } = require("mongoose");

const SOURCES = ["check_page"]; // the report-a-phish inbox (roadmap Plan 5) adds "mail"
const KINDS = ["url", "email", "phone"];
const VERDICTS = ["ours", "impostor", "unknown"];
const STATUSES = ["new", "reviewed"];

/**
 * Something a member of the public reported as suspicious. Starts with the check page; the
 * report-a-phish inbox can adopt the collection and add its own source and fields.
 * `ipKey` is an HMAC of the reporter's IP, never the IP itself.
 */
const phishReportSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    source: { type: String, enum: SOURCES, required: true },
    kind: { type: String, enum: KINDS, required: true },
    value: { type: String, required: true, maxlength: 2048 },
    subject: { type: String, required: true },
    verdict: { type: String, enum: VERDICTS, required: true },
    note: { type: String, trim: true, maxlength: 1000 },
    contact: { type: String, trim: true, maxlength: 254 },
    lang: { type: String, enum: ["en", "fr"], default: "en" },
    ipKey: { type: String },
    status: { type: String, enum: STATUSES, default: "new" },
  },
  { timestamps: true, collection: "phish_reports" }
);

phishReportSchema.index({ userId: 1, createdAt: -1 });

module.exports = model("PhishReport", phishReportSchema);
module.exports.SOURCES = SOURCES;
module.exports.KINDS = KINDS;
module.exports.VERDICTS = VERDICTS;
