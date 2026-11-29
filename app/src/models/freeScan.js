const { Schema, model } = require("mongoose");

/**
 * One public scan result, cached per domain (spec 2026-11-29-free-scan-design.md).
 * The TTL index drops a row at `expiresAt`: 24 h after a finished scan, 10 min after a failed one.
 */
const detailSchema = new Schema(
  {
    name: String,
    a: [{ type: String }],
    mx: [{ type: String }],
    spf: Boolean,
    live: Boolean,
    clone: Boolean,
    mailReady: Boolean,
    status: Number,
    title: String,
  },
  { _id: false }
);

const freeScanSchema = new Schema(
  {
    domain: { type: String, required: true, lowercase: true, trim: true, unique: true },
    status: { type: String, enum: ["queued", "running", "done", "failed"], default: "queued" },
    error: { type: String },
    counts: {
      candidates: Number,
      lookalikes: Number,
      liveClones: Number,
      mailReady: Number,
    },
    posture: {
      grade: { type: String, enum: ["A", "B", "C", "D", "F"] },
      findings: [{ type: String }],
      spf: { present: Boolean, policy: String, lookups: Number },
      dmarc: { present: Boolean, policy: String, rua: String },
      dkim: { selectorsFound: [{ type: String }] },
    },
    details: [detailSchema],
    requestedAt: { type: Date, default: Date.now },
    startedAt: { type: Date },
    finishedAt: { type: Date },
    expiresAt: { type: Date, required: true },
  },
  { timestamps: true, collection: "free_scans" }
);

freeScanSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = model("FreeScan", freeScanSchema);
