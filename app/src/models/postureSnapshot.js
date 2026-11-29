const { Schema, model } = require("mongoose");

/** A copy of a domain's email posture at each weekly check, for the report's trend. */
const postureSnapshotSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    checkedAt: { type: Date, required: true },
    grade: { type: String, enum: ["A", "B", "C", "D", "F"], required: true },
    findings: [{ type: String }],
  },
  { collection: "posture_snapshots" }
);

postureSnapshotSchema.index({ domainId: 1, checkedAt: 1 }, { unique: true });
postureSnapshotSchema.index({ userId: 1 });

module.exports = model("PostureSnapshot", postureSnapshotSchema);
