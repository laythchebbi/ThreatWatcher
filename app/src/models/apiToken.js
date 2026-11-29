const { Schema, model } = require("mongoose");

const SCOPES = ["read"];

/**
 * Personal API token for the MCP endpoint (services/api-tokens.js). Only the sha256 of the
 * token is stored. `sessionVersion` is the owner's at creation: a password or email change
 * bumps the user's and voids the token.
 */
const apiTokenSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: "User", required: true, index: true },
    name: { type: String, required: true, trim: true, maxlength: 60 },
    tokenHash: { type: String, required: true, unique: true },
    prefix: { type: String, required: true },
    scope: { type: String, enum: SCOPES, default: "read" },
    sessionVersion: { type: Number, required: true },
    expiresAt: { type: Date, default: null },
    lastUsedAt: { type: Date },
  },
  { timestamps: true, collection: "api_tokens" }
);

module.exports = model("ApiToken", apiTokenSchema);
module.exports.SCOPES = SCOPES;
