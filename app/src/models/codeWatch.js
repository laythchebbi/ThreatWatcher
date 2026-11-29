const { Schema, model } = require("mongoose");

const ECOSYSTEMS = ["npm", "pypi", "nuget"];
const PLATFORMS = ["github", "gitlab", ...ECOSYSTEMS];

/**
 * The code-host and package watch setting, one per account. Off until the customer opts in
 * (spec 2026-11-29-code-package-watch-design).
 */
const codeWatchSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    enabled: { type: Boolean, default: false },
    // The customer's real packages: lookalikes of these are high severity.
    ownPackages: [
      {
        _id: false,
        ecosystem: { type: String, enum: ECOSYSTEMS, required: true },
        name: { type: String, required: true, trim: true },
      },
    ],
    // The customer's real orgs, groups and publisher accounts: their results are skipped.
    ownAccounts: [
      {
        _id: false,
        platform: { type: String, enum: PLATFORMS, required: true },
        name: { type: String, required: true, trim: true, lowercase: true },
      },
    ],
    nextRunAt: { type: Date, default: null },
    runningSince: { type: Date, default: null },
    lastRunAt: { type: Date, default: null },
    baselineDoneAt: { type: Date, default: null },
    lastErrors: [{ _id: false, source: String, message: String }],
  },
  { timestamps: true, collection: "codewatches" }
);

codeWatchSchema.index({ enabled: 1, nextRunAt: 1 });

module.exports = model("CodeWatch", codeWatchSchema);
module.exports.ECOSYSTEMS = ECOSYSTEMS;
module.exports.PLATFORMS = PLATFORMS;
