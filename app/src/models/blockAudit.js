const { Schema, model } = require("mongoose");

/** Append-only record of every blocking change. Written only through services/blocking/audit.js. */
const blockAuditSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    entryId: { type: Schema.Types.ObjectId, ref: "BlockEntry" },
    at: { type: Date, required: true, default: Date.now },
    actor: { type: String, enum: ["user", "system", "feed"], required: true },
    action: { type: String, required: true },
    host: { type: String },
    detail: { type: Schema.Types.Mixed },
  },
  { collection: "blockaudits" }
);

blockAuditSchema.index({ userId: 1, at: -1 });

module.exports = model("BlockAudit", blockAuditSchema);
