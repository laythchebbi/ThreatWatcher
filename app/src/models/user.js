const { Schema, model } = require("mongoose");

/**
 * Account. Password hash is scrypt (services/password.js). `sessionVersion`
 * is embedded in every session cookie; bumping it revokes them all.
 */
const userSchema = new Schema(
  {
    email: { type: String, required: true, lowercase: true, trim: true, unique: true },
    passwordHash: { type: String, required: true },
    emailVerifiedAt: { type: Date, default: null },
    sessionVersion: { type: Number, default: 1 },
    verifyTokenHash: { type: String },
    verifyTokenExpiresAt: { type: Date },
    resetTokenHash: { type: String },
    resetTokenExpiresAt: { type: Date },
    timezone: { type: String, default: "UTC" },
    // Profile (Settings → Profile); each optional, at most 80 characters.
    name: { type: String, trim: true },
    company: { type: String, trim: true },
    jobTitle: { type: String, trim: true },
    // Last case number handed out to this user's domains (see services/targets.js).
    targetSeq: { type: Number, default: 0 },
    // Visit tracking for the "new since your last visit" highlight (lib/visit.js).
    lastSeenAt: { type: Date },
    prevVisitAt: { type: Date },
  },
  { timestamps: true, collection: "users" }
);

module.exports = model("User", userSchema);
