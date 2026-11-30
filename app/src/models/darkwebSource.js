const { Schema, model } = require("mongoose");

/** Dark web and leak sources: seeded by the operator or added by an admin. */
const darkwebSourceSchema = new Schema(
  {
    url: { type: String, required: true, unique: true, trim: true },
    // "forum" and "other" are legacy values kept so old rows still load.
    kind: {
      type: String,
      enum: ["ransomlook", "telegram", "web", "onion", "forum", "other"],
      default: "onion",
    },
    channel: { type: String },
    builtin: { type: Boolean, default: false },
    title: { type: String, default: "" },
    enabled: { type: Boolean, default: true },
    lastCrawledAt: { type: Date },
    nextReadAt: { type: Date, default: Date.now, index: true },
    readingSince: { type: Date, default: null },
    lastItems: { type: Number, default: 0 },
    lastError: { type: String, default: null },
    lastErrorAt: { type: Date, default: null },
    failures: { type: Number, default: 0 },
    addedBy: { type: Schema.Types.ObjectId, ref: "User" },
    lastStatus: { type: String, enum: ["ok", "error", "unreachable"], default: "ok" },
  },
  { timestamps: true, collection: "darkweb_sources" }
);

module.exports = model("DarkwebSource", darkwebSourceSchema);
