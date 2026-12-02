const { AdvisorCandidate } = require("../../models");

/**
 * The interface feature #14 (registration advisor) reads from: record a name that is not
 * registered. Idempotent per domain and name; repeated sightings bump `seenCount`.
 * @param {{ userId: any, domainId: any, name: string, source: string, detail?: object, now?: Date }} input
 */
async function recordUnregistered({
  userId,
  domainId,
  name,
  source,
  detail = {},
  now = new Date(),
}) {
  await AdvisorCandidate.updateOne(
    { domainId, name: String(name).toLowerCase() },
    {
      $setOnInsert: { userId, firstSeenAt: now },
      $set: { lastSeenAt: now, registeredSeenAt: null, [`detail.${source}`]: detail },
      $addToSet: { sources: source },
      $inc: { seenCount: 1 },
    },
    { upsert: true }
  );
}

/** A name recorded earlier is now registered. No-op when it was never recorded. */
async function markRegistered({ domainId, name, now = new Date() }) {
  await AdvisorCandidate.updateOne(
    { domainId, name: String(name).toLowerCase(), registeredSeenAt: null },
    { $set: { registeredSeenAt: now } }
  );
}

module.exports = { recordUnregistered, markRegistered };
