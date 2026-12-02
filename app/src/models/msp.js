const { Schema, model } = require("mongoose");

/** MSP roles, lowest first (spec 2026-11-29-msp-console-design.md §3). */
const ROLES = ["viewer", "analyst", "admin", "owner"];

/** One MSP. Its clients are `User` rows with kind "workspace" and `mspId` set to this id. */
const organizationSchema = new Schema(
  {
    name: { type: String, required: true, trim: true },
    createdBy: { type: Schema.Types.ObjectId, ref: "User", required: true },
    branding: {
      productName: { type: String, trim: true, default: "Threat Watcher" },
      accent: { type: String, trim: true },
      supportEmail: { type: String, trim: true, lowercase: true },
    },
  },
  { timestamps: true, collection: "organizations" }
);

/** A person's place in one MSP. `allClients: false` limits them to `clientIds`. */
const membershipSchema = new Schema(
  {
    orgId: { type: Schema.Types.ObjectId, ref: "Organization", required: true },
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    role: { type: String, enum: ROLES, required: true },
    allClients: { type: Boolean, default: true },
    clientIds: [{ type: Schema.Types.ObjectId, ref: "User" }],
  },
  { timestamps: true, collection: "memberships" }
);
membershipSchema.index({ orgId: 1, userId: 1 }, { unique: true });
// Phase 1: one MSP per person.
membershipSchema.index({ userId: 1 }, { unique: true });

/** Invite link. Only the sha256 of the token is stored; single use; 7 days. */
const mspInviteSchema = new Schema(
  {
    orgId: { type: Schema.Types.ObjectId, ref: "Organization", required: true },
    role: { type: String, enum: ROLES, required: true },
    allClients: { type: Boolean, default: true },
    clientIds: [{ type: Schema.Types.ObjectId, ref: "User" }],
    tokenHash: { type: String, required: true, unique: true },
    expiresAt: { type: Date, required: true },
    createdBy: { type: Schema.Types.ObjectId, ref: "User", required: true },
    acceptedBy: { type: Schema.Types.ObjectId, ref: "User" },
    acceptedAt: { type: Date },
  },
  { timestamps: true, collection: "msp_invites" }
);
mspInviteSchema.index({ orgId: 1, createdAt: -1 });

/** A client domain that was removed; with Domain.createdAt it gives the monthly peak. */
const mspDomainLogSchema = new Schema(
  {
    orgId: { type: Schema.Types.ObjectId, ref: "Organization", required: true },
    workspaceId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    domainId: { type: Schema.Types.ObjectId, required: true, unique: true },
    name: { type: String, required: true },
    addedAt: { type: Date, required: true },
    removedAt: { type: Date, required: true },
  },
  { collection: "msp_domain_log" }
);
mspDomainLogSchema.index({ orgId: 1, removedAt: 1 });

const models = {
  Organization: model("Organization", organizationSchema),
  Membership: model("Membership", membershipSchema),
  MspInvite: model("MspInvite", mspInviteSchema),
  MspDomainLog: model("MspDomainLog", mspDomainLogSchema),
};

module.exports = { ...models, models, ROLES };
