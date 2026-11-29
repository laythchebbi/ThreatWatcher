const { Schema, model } = require("mongoose");
const { SEVERITIES, STATES } = require("./sighting");
const { PLATFORMS } = require("./codeWatch");

/**
 * A code-host account or repository, or a package, whose name is close to the brand or to one
 * of the customer's own packages. A sighting of its own kind: `Sighting.lookalike` is always a
 * hostname, so these live apart (spec 2026-11-29-code-package-watch-design).
 */
const codeSightingSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    // The domain whose brand term matched (own-package matches: the first domain).
    domainId: { type: Schema.Types.ObjectId, ref: "Domain" },
    platform: { type: String, enum: PLATFORMS, required: true },
    assetType: { type: String, enum: ["org", "repo", "group", "project", "package"] },
    // As the source writes it; `key` is the normalised form used for uniqueness.
    name: { type: String, required: true, trim: true },
    key: { type: String, required: true },
    url: { type: String },
    owner: { type: String },
    owners: [{ type: String }],
    description: { type: String },
    sourceCreatedAt: { type: Date },
    // matchName()'s result; `kind` because a key named `type` means a type to mongoose.
    match: {
      kind: String,
      term: String,
      ownPackage: String,
      distance: Number,
    },
    severity: { type: String, enum: SEVERITIES, default: "low" },
    state: { type: String, enum: STATES, default: "open" },
    dismissedAtSeverity: { type: String, enum: SEVERITIES },
    firstSeenAt: { type: Date, default: Date.now },
    lastSeenAt: { type: Date, default: Date.now },
    baseline: { type: Boolean, default: false },
  },
  { timestamps: true, collection: "codesightings" }
);

codeSightingSchema.index({ userId: 1, platform: 1, key: 1 }, { unique: true });
codeSightingSchema.index({ userId: 1, state: 1 });

module.exports = model("CodeSighting", codeSightingSchema);
