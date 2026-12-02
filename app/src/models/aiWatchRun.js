const { Schema, model } = require("mongoose");

const VERDICTS = ["owned", "common", "sighting", "unregistered", "unknown"];

/**
 * One weekly AI-assistant watch run for one domain. Answers are not stored: only the question,
 * token counts, a SHA-256 of the answer and what was extracted from it (hosts, phone numbers).
 */
const aiWatchRunSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    startedAt: { type: Date, required: true },
    finishedAt: Date,
    capUsd: Number,
    costUsd: { type: Number, default: 0 },
    capped: { type: Boolean, default: false },
    providers: [
      {
        _id: false,
        id: String,
        model: String,
        calls: Number,
        inputTokens: Number,
        outputTokens: Number,
        costUsd: Number,
        error: String,
      },
    ],
    answers: [
      {
        _id: false,
        provider: String,
        model: String,
        question: String,
        stop: String,
        inputTokens: Number,
        outputTokens: Number,
        costUsd: Number,
        answerSha256: String,
        answerChars: Number,
        error: String,
        hosts: [{ type: String }],
        phones: [{ type: String }],
      },
    ],
    hosts: [
      {
        _id: false,
        host: String,
        verdict: { type: String, enum: VERDICTS },
        providers: [{ type: String }],
        questions: [{ type: String }],
      },
    ],
    phones: [
      {
        _id: false,
        phone: String,
        known: Boolean,
        newNumber: Boolean,
        providers: [{ type: String }],
      },
    ],
  },
  { collection: "aiwatch_runs" }
);

aiWatchRunSchema.index({ domainId: 1, startedAt: -1 });
aiWatchRunSchema.index({ startedAt: 1 }, { expireAfterSeconds: 400 * 24 * 3600 });

module.exports = model("AiWatchRun", aiWatchRunSchema);
module.exports.VERDICTS = VERDICTS;
