// Retention for the executive name watch: matches live 180 days after they were last seen.
// The TTL index on PersonMatch.expiresAt does the same in MongoDB; this purge makes it
// deterministic and also removes matches whose person is gone.
const WatchedPerson = require("../../models/watchedPerson");
const PersonMatch = require("../../models/personMatch");

/**
 * @param {{ now?: Date }} [opts]
 * @returns {Promise<{ expired: number, orphans: number }>}
 */
async function purgeMatches({ now = new Date() } = {}) {
  const expired = await PersonMatch.deleteMany({ expiresAt: { $lte: now } });
  const personIds = await PersonMatch.distinct("personId");
  const alive = new Set(
    (await WatchedPerson.find({ _id: { $in: personIds } }, { _id: 1 }).lean()).map((p) =>
      String(p._id)
    )
  );
  const dead = personIds.filter((id) => !alive.has(String(id)));
  const orphans = dead.length ? await PersonMatch.deleteMany({ personId: { $in: dead } }) : null;
  return { expired: expired.deletedCount, orphans: orphans ? orphans.deletedCount : 0 };
}

module.exports = { purgeMatches };
