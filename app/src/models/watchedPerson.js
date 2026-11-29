const { Schema, model } = require("mongoose");

/** Sources a person can consent to (spec 2026-11-29-exec-name-watch). */
const PERSON_SOURCES = ["registration", "lookalike", "certificate", "leak"];

/**
 * A person (usually an executive) whose name is watched, with the consent that allows it.
 * Holds the minimum: names as typed, a common-name flag, the consent record and run
 * bookkeeping. Removing the person deletes their matches (services/people).
 */
const watchedPersonSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, index: true },
    firstName: { type: String, required: true, trim: true, maxlength: 60 },
    lastName: { type: String, required: true, trim: true, maxlength: 60 },
    otherNames: {
      type: [{ type: String, trim: true, maxlength: 80 }],
      validate: { validator: (v) => v.length <= 3, message: "At most three other names." },
    },
    common: { type: Boolean, default: false },
    consent: {
      givenBy: { type: String, required: true, trim: true, maxlength: 80 },
      givenAt: { type: Date, required: true },
      scope: {
        type: [{ type: String, enum: PERSON_SOURCES }],
        validate: { validator: (v) => v.length > 0, message: "Consent covers no source." },
      },
      noticeVersion: { type: String, required: true },
      reference: { type: String, trim: true, maxlength: 120 },
      recordedBy: { type: Schema.Types.ObjectId, ref: "User", required: true },
      recordedAt: { type: Date, required: true },
    },
    nextRunAt: { type: Date, default: Date.now },
    runningSince: { type: Date, default: null },
    lastRunAt: { type: Date },
    baselineDoneAt: { type: Date, default: null },
    certCursor: { type: String, default: null },
    lastRun: {
      at: Date,
      found: Number,
      stored: Number,
      capped: { type: Boolean, default: false },
      errors: [{ type: String }],
    },
  },
  { timestamps: true, collection: "watched_people" }
);

watchedPersonSchema.index({ nextRunAt: 1 });

module.exports = model("WatchedPerson", watchedPersonSchema);
module.exports.PERSON_SOURCES = PERSON_SOURCES;
