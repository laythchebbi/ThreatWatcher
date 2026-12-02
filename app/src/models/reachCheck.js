const { Schema, model } = require("mongoose");

const STATUSES = ["queued", "running", "done", "failed"];

/**
 * "Did it reach us?" result for one sighting: counts and timestamps only. No recipient
 * address, user name, subject or message ID is ever stored here.
 */
const reachCheckSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true, unique: true },
    lookalike: { type: String, required: true, lowercase: true, trim: true },
    status: { type: String, enum: STATUSES, default: "queued" },
    requestedAt: { type: Date, default: Date.now },
    startedAt: { type: Date },
    finishedAt: { type: Date },
    error: { type: String },
    mail: {
      windowDays: Number,
      messages: Number,
      recipients: Number,
      delivered: Number,
      quarantined: Number,
      filtered: Number,
      failed: Number,
      outbound: Number,
      firstAt: Date,
      lastAt: Date,
    },
    clicks: {
      available: Boolean,
      error: String,
      windowDays: Number,
      clicks: Number,
      users: Number,
      allowed: Number,
      blocked: Number,
      clickedThrough: Number,
      firstAt: Date,
      lastAt: Date,
    },
  },
  { timestamps: true, collection: "reachChecks" }
);

reachCheckSchema.index({ userId: 1, status: 1 });
reachCheckSchema.index({ domainId: 1 });

module.exports = model("ReachCheck", reachCheckSchema);
module.exports.STATUSES = STATUSES;
