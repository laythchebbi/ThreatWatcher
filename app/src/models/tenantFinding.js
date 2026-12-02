const { Schema, model } = require("mongoose");

const KINDS = ["risky_grant", "device_code_signin", "ca_device_code"];

/**
 * One result of a tenant check: an app grant, a device-code sign-in or the Conditional Access gap.
 * `detail` holds the few fields the page shows, never the Graph object it came from.
 */
const tenantFindingSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    tenantId: { type: String, required: true },
    key: { type: String, required: true },
    kind: { type: String, enum: KINDS, required: true },
    severity: { type: String, enum: ["low", "medium", "high", "critical"], required: true },
    title: { type: String, required: true },
    detail: { type: Schema.Types.Mixed, default: {} },
    baseline: { type: Boolean, default: false },
    firstSeenAt: { type: Date, default: Date.now },
    lastSeenAt: { type: Date, default: Date.now },
    resolvedAt: { type: Date, default: null },
  },
  { timestamps: true, collection: "tenantfindings", minimize: false }
);

tenantFindingSchema.index({ userId: 1, key: 1 }, { unique: true });
tenantFindingSchema.index({ userId: 1, resolvedAt: 1, firstSeenAt: -1 });

module.exports = model("TenantFinding", tenantFindingSchema);
module.exports.KINDS = KINDS;
