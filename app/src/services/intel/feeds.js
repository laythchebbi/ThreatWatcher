const crypto = require("crypto");
const IntelFeed = require("../../models/intelFeed");

/** Feed records and TAXII tokens. Tokens are shown once; only a SHA-256 is stored. */

const TOKEN_PREFIX = "twx_";

/** @param {string} token */
function hashToken(token) {
  return crypto.createHash("sha256").update(token, "utf8").digest("hex");
}

/** The user's feed, created on first use with a fresh collection id. */
async function getOrCreate(userId) {
  const found = await IntelFeed.findOne({ userId });
  if (found) return found;
  try {
    return await IntelFeed.create({ userId, taxii: { collectionId: crypto.randomUUID() } });
  } catch (err) {
    // Two first requests raced on the unique userId index.
    if (err && err.code === 11000) return IntelFeed.findOne({ userId });
    throw err;
  }
}

/**
 * New TAXII token for the feed; replaces any previous one.
 * @returns {Promise<string>} the token, which is never stored or shown again
 */
async function issueToken(feed, now = new Date()) {
  const token = TOKEN_PREFIX + crypto.randomBytes(32).toString("base64url");
  await IntelFeed.updateOne(
    { _id: feed._id },
    {
      $set: {
        "taxii.tokenHash": hashToken(token),
        "taxii.tokenHint": token.slice(-4),
        "taxii.tokenCreatedAt": now,
      },
    }
  );
  return token;
}

async function revokeToken(feed) {
  await IntelFeed.updateOne(
    { _id: feed._id },
    { $unset: { "taxii.tokenHash": 1, "taxii.tokenHint": 1, "taxii.tokenCreatedAt": 1 } }
  );
}

/** Feed for a presented token, or null. */
async function findByToken(token) {
  if (typeof token !== "string" || !token.startsWith(TOKEN_PREFIX) || token.length > 200)
    return null;
  return IntelFeed.findOne({ "taxii.tokenHash": hashToken(token) });
}

module.exports = { TOKEN_PREFIX, hashToken, getOrCreate, issueToken, revokeToken, findByToken };
