const { Schema, model } = require("mongoose");

/**
 * Per-user takedown settings: who the reports come from and the keys for the channels that
 * accept reports through an API. Without a key, a channel falls back to prepared text.
 */
const takedownSettingsSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    reporterName: { type: String, trim: true },
    reporterEmail: { type: String, trim: true, lowercase: true },
    followUpHours: { type: Number, default: 48, min: 1, max: 720 },
    cloudflare: { accountId: String, apiToken: String },
  },
  { timestamps: true, collection: "takedown_settings" }
);

module.exports = model("TakedownSettings", takedownSettingsSchema);
