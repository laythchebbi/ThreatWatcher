const { Schema, model } = require("mongoose");

/** One triage action by the user (dismiss, ignore, reopen), dated, for the report. */
const actionLogSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    subject: { type: String, enum: ["sighting", "mention"], required: true },
    subjectId: { type: Schema.Types.ObjectId, required: true },
    // The lookalike name or the mention's source reference, kept if the subject is deleted.
    label: { type: String, default: "" },
    action: { type: String, required: true },
    reason: { type: String },
    at: { type: Date, required: true, default: Date.now },
  },
  { collection: "action_log" }
);

actionLogSchema.index({ userId: 1, at: -1 });
actionLogSchema.index({ domainId: 1 });

module.exports = model("ActionLog", actionLogSchema);
