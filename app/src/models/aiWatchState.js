const { Schema, model } = require("mongoose");

/** Per-domain schedule of the weekly AI-assistant watch, plus the numbers the customer owns. */
const aiWatchStateSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true, unique: true },
    nextRunAt: { type: Date, default: Date.now },
    runningSince: { type: Date, default: null },
    lastRunAt: { type: Date, default: null },
    // "+" and digits, as extract.js writes them.
    knownPhones: [{ type: String, trim: true }],
  },
  { timestamps: true, collection: "aiwatch_states" }
);

aiWatchStateSchema.index({ nextRunAt: 1 });

module.exports = model("AiWatchState", aiWatchStateSchema);
