const { Schema, model } = require("mongoose");

/**
 * The customer's read-only Microsoft 365 app registration, one per account (spec
 * 2026-11-29-reach-check-design.md). The client secret is sealed (lib/secret-box.js, purpose
 * "m365-client-secret") and only its last four characters are kept in clear for the page.
 */
const m365ConnectionSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    tenantId: { type: String, required: true, lowercase: true, trim: true },
    clientId: { type: String, required: true, lowercase: true, trim: true },
    secretBox: { type: String, required: true },
    secretHint: { type: String },
    // The customer has Defender for Office Plan 2 and granted ThreatHunting.Read.All.
    clicks: { type: Boolean, default: false },
    verifiedAt: { type: Date },
    lastError: { type: String },
    lastErrorAt: { type: Date },
  },
  { timestamps: true, collection: "m365Connections" }
);

module.exports = model("M365Connection", m365ConnectionSchema);
