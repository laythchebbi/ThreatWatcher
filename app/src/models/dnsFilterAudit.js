const { Schema, model } = require("mongoose");

/** Append-only log of every DNS-filter change. Written only by services/dnsfilter/audit.js. */
const auditSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    entryId: { type: Schema.Types.ObjectId, ref: "DnsFilterEntry" },
    actor: { type: String, enum: ["user", "system"], required: true },
    action: { type: String, required: true },
    host: String,
    detail: { type: Schema.Types.Mixed },
    at: { type: Date, default: Date.now },
  },
  { collection: "dnsfilteraudits" }
);

auditSchema.index({ userId: 1, at: -1 });

module.exports = model("DnsFilterAudit", auditSchema);
