const { Schema, model } = require("mongoose");

/**
 * One evidence capture of one sighting. Files are stored once at capture and never rebuilt;
 * a download zips the same bytes with the custody log as it stands then. Spec:
 * docs/superpowers/specs/2026-11-29-evidence-package-design.md
 */
const evidencePackageSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, ref: "Domain", required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting", required: true },
    lookalike: { type: String, required: true },
    folder: { type: String, required: true },
    status: { type: String, enum: ["building", "ready", "failed"], default: "building" },
    error: String,
    requestedBy: { type: String, required: true },
    requestedAt: { type: Date, required: true },
    sealedAt: Date,
    manifestSha256: String,
    // `manifest: false` for the files the manifest cannot cover (the timestamp tokens).
    files: [
      {
        _id: false,
        name: { type: String, required: true },
        sha256: { type: String, required: true },
        size: { type: Number, required: true },
        manifest: { type: Boolean, default: true },
        data: { type: Buffer, required: true },
      },
    ],
    timestamps: [
      {
        _id: false,
        url: String,
        ok: Boolean,
        error: String,
        genTime: Date,
        serial: String,
        policy: String,
        signerSubject: String,
        chainsToPublicRoot: Boolean,
        // "pinned" (EVIDENCE_TSA_CA_FILE), "public-tls-store", or null when nothing vouches
        anchor: String,
        problems: [{ type: String }],
      },
    ],
    // `at` stays the ISO string that was hashed, so the chain re-verifies byte for byte.
    custody: [
      {
        _id: false,
        seq: Number,
        at: String,
        actor: String,
        action: String,
        detail: String,
        prev: String,
        hash: String,
      },
    ],
    facts: { type: Schema.Types.Mixed },
  },
  { timestamps: true, collection: "evidencepackages" }
);

evidencePackageSchema.index({ sightingId: 1, requestedAt: -1 });
evidencePackageSchema.index({ userId: 1, status: 1 });
// One build in flight per sighting, enforced by the database rather than a check-then-insert.
evidencePackageSchema.index(
  { sightingId: 1 },
  {
    unique: true,
    partialFilterExpression: { status: "building" },
    name: "one_building_per_sighting",
  }
);
evidencePackageSchema.index({ domainId: 1 });

module.exports = model("EvidencePackage", evidencePackageSchema);
