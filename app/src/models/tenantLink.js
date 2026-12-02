const { Schema, model } = require("mongoose");

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CHECK_STATUSES = ["pending", "ok", "needs_p1", "forbidden", "error"];

/** Result of one check on the last run. A function, not a sub-schema, so checkJs can type it. */
const check = () => ({
  status: { type: String, enum: CHECK_STATUSES, default: "pending" },
  at: { type: Date },
  message: { type: String, default: "" },
});

/**
 * A customer's Microsoft 365 tenant, connected by admin consent to Threat Watcher's multi-tenant
 * app (spec 2026-11-29-m365-tenant-connector). Holds no raw Graph data, only check state and the
 * sealed client-credentials access token, which Disconnect deletes with the row.
 */
const tenantLinkSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    tenantId: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      match: GUID,
      unique: true,
    },
    status: { type: String, enum: ["connected", "consent_missing"], default: "connected" },
    connectedAt: { type: Date, default: Date.now },
    lastCheckAt: { type: Date, default: null },
    nextCheckAt: { type: Date, default: Date.now },
    lastError: { type: String, default: "" },
    signInsCheckedAt: { type: Date, default: null },
    checks: {
      grants: check(),
      signIns: check(),
      conditionalAccess: check(),
    },
    token: {
      sealed: { type: String },
      expiresAt: { type: Number },
    },
  },
  { timestamps: true, collection: "tenantlinks" }
);

tenantLinkSchema.index({ nextCheckAt: 1 });

module.exports = model("TenantLink", tenantLinkSchema);
module.exports.CHECK_STATUSES = CHECK_STATUSES;
