const { Schema, model } = require("mongoose");

/**
 * One customer's public "Is this really us?" page (feature 19). The slug is random so the list of
 * customers cannot be enumerated; owned and scam lists answer the lookup, nothing else is shown.
 */
const checkPageSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, unique: true },
    slug: { type: String, required: true, unique: true },
    enabled: { type: Boolean, default: false },
    displayName: { type: String, trim: true },
    ownedDomains: [{ type: String, lowercase: true, trim: true }],
    ownedPhones: [{ type: String, trim: true }],
    impostorPhones: [{ type: String, trim: true }],
    // False until the owner saves once; the settings form prefills watched domains until then.
    saved: { type: Boolean, default: false },
  },
  { timestamps: true, collection: "check_pages" }
);

module.exports = model("CheckPage", checkPageSchema);
