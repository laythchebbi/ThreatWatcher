const { Schema, model } = require("mongoose");
const { SEVERITIES } = require("./sighting");

/**
 * One customer's threat-intel outputs: the TAXII collection and the Sentinel
 * push (spec 2026-11-29-sentinel-taxii-design.md). Secrets are never stored in
 * clear: the TAXII token as a SHA-256, the client secret sealed (secret-box.js).
 */
const intelFeedSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    minSeverity: { type: String, enum: SEVERITIES, default: "medium" },
    syncedAt: { type: Date, default: null },
    taxii: {
      collectionId: { type: String, required: true },
      tokenHash: { type: String },
      tokenHint: { type: String },
      tokenCreatedAt: { type: Date },
      lastPolledAt: { type: Date },
    },
    sentinel: {
      tenantId: { type: String },
      clientId: { type: String },
      secretSealed: { type: String },
      workspaceId: { type: String },
      ingestEndpoint: { type: String },
      dcrImmutableId: { type: String },
      streamName: { type: String, default: "Custom-ThreatWatcherEvents" },
      eventsEnabled: { type: Boolean, default: false },
      indicatorsEnabled: { type: Boolean, default: false },
      eventCursor: { at: Date, id: { type: Schema.Types.ObjectId } },
      indicatorCursor: { at: Date, id: String },
      lastEventsPushAt: { type: Date },
      lastIndicatorsPushAt: { type: Date },
      eventsError: { type: String },
      eventsErrorAt: { type: Date },
      indicatorsError: { type: String },
      indicatorsErrorAt: { type: Date },
    },
  },
  { timestamps: true, collection: "intel_feeds" }
);

// Partial, not sparse: feeds without a token must not collide on a shared null.
intelFeedSchema.index(
  { "taxii.tokenHash": 1 },
  { unique: true, partialFilterExpression: { "taxii.tokenHash": { $type: "string" } } }
);
intelFeedSchema.index({ "taxii.collectionId": 1 }, { unique: true });

module.exports = model("IntelFeed", intelFeedSchema);
