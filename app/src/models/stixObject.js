const { Schema, model } = require("mongoose");

/**
 * The latest version of one STIX object in a customer's collection. `dateAdded`
 * is when this version was stored (TAXII date_added; the push cursor uses it).
 */
const stixObjectSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    stixId: { type: String, required: true },
    type: { type: String, required: true },
    sightingId: { type: Schema.Types.ObjectId, ref: "Sighting" },
    fingerprint: { type: String, required: true },
    version: { type: String, required: true },
    dateAdded: { type: Date, required: true },
    expired: { type: Boolean, default: false },
    pruneAt: { type: Date, default: null },
    object: { type: Schema.Types.Mixed, required: true },
  },
  { collection: "stix_objects", minimize: false }
);

stixObjectSchema.index({ userId: 1, stixId: 1 }, { unique: true });
stixObjectSchema.index({ userId: 1, dateAdded: 1, stixId: 1 });

module.exports = model("StixObject", stixObjectSchema);
