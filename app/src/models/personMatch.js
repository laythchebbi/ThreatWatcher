const { Schema, model } = require("mongoose");
const { SEVERITIES } = require("./sighting");
const { PERSON_SOURCES } = require("./watchedPerson");

/**
 * One place a watched person's name was found. Kept 180 days after it was last seen
 * (`expiresAt`, TTL index plus the purge in services/people/retention.js).
 * Not copied into `events`: those have no retention and need a domain.
 */
const personMatchSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    personId: { type: Schema.Types.ObjectId, ref: "WatchedPerson", required: true },
    source: { type: String, enum: PERSON_SOURCES, required: true },
    // Matched domain or certificate name, or the item reference for a leak
    // (services/darkweb/refs.js: never an onion address).
    ref: { type: String, required: true, maxlength: 2048 },
    variant: { type: String, enum: ["full", "alias", "reversed", "initial"], required: true },
    brand: { type: Boolean, default: false },
    excerpt: { type: String, default: "", maxlength: 200 },
    severity: { type: String, enum: SEVERITIES, default: "medium" },
    baseline: { type: Boolean, default: false },
    state: { type: String, enum: ["open", "dismissed"], default: "open" },
    firstSeenAt: { type: Date, required: true },
    lastSeenAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
    alertedAt: { type: Date, default: null },
  },
  { timestamps: true, collection: "person_matches" }
);

personMatchSchema.index({ personId: 1, source: 1, ref: 1 }, { unique: true });
personMatchSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
personMatchSchema.index({ userId: 1, lastSeenAt: -1 });

module.exports = model("PersonMatch", personMatchSchema);
