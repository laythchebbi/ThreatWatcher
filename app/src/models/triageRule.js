const { Schema, model } = require("mongoose");

const FIELDS = ["registrar", "nameserver", "mx", "ip"];

/** "Never alert on …": one structured comparison, for all domains or one (`domainId`). */
const triageRuleSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", default: null },
    field: { type: String, enum: FIELDS, required: true },
    value: { type: String, required: true },
    display: { type: String },
    note: { type: String, default: "" },
  },
  { timestamps: true, collection: "triagerules" }
);

triageRuleSchema.index({ userId: 1, field: 1, value: 1, domainId: 1 }, { unique: true });

module.exports = model("TriageRule", triageRuleSchema);
module.exports.FIELDS = FIELDS;
