const { Schema, model } = require("mongoose");

/** The customer's rating model: logistic regression weights over the triage features. */
const triageModelSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    status: { type: String, enum: ["learning", "ready"], default: "learning" },
    version: { type: Number },
    bias: { type: Number, default: 0 },
    weights: { type: Schema.Types.Mixed, default: null },
    n: { type: Number, default: 0 },
    positives: { type: Number, default: 0 },
    negatives: { type: Number, default: 0 },
    agreed: { type: Number, default: 0 },
    lambda: { type: Number },
    trainedAt: { type: Date },
  },
  { collection: "triagemodels" }
);

module.exports = model("TriageModel", triageModelSchema);
