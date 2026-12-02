const { Schema, model } = require("mongoose");

const KINDS = ["owned", "partner"];

/** A domain the customer owns or a partner owns; lookalikes equal to it or under it are hidden. */
const listedDomainSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true },
    name: { type: String, required: true, lowercase: true, trim: true },
    kind: { type: String, enum: KINDS, required: true },
  },
  { timestamps: true, collection: "listeddomains" }
);

listedDomainSchema.index({ userId: 1, name: 1 }, { unique: true });

module.exports = model("ListedDomain", listedDomainSchema);
module.exports.KINDS = KINDS;
