const logger = require("../../logger");
const { Domain, Sighting, StixObject, IntelFeed } = require("../../models");
const {
  TLP_AMBER,
  producerIdentity,
  indicatorFor,
  indicatorId,
  fingerprint,
  meetsMin,
  stixTime,
} = require("./stix");
const { validate, isDomain } = require("./stix-validate");

/** Expired indicators stay in the collection this long so pollers see the expiry. */
const PRUNE_AFTER_MS = 30 * 24 * 60 * 60 * 1000;

const SIGHTING_FIELDS = {
  domainId: 1,
  lookalike: 1,
  firstSeenAt: 1,
  severity: 1,
  state: 1,
  inactive: 1,
  "dns.a": 1,
  "dns.mx": 1,
  "http.hasPasswordForm": 1,
  "rdap.registrar": 1,
  "rdap.defensive": 1,
};

/** A later version must have a later `modified` (STIX 3.6), even within one millisecond. */
function nextModified(prev, now) {
  if (!prev) return now;
  return new Date(Math.max(now.getTime(), Date.parse(prev.version) + 1));
}

function eligible(s, minSeverity) {
  return (
    s.state === "open" &&
    !s.inactive &&
    !s.rdap?.defensive &&
    meetsMin(s.severity, minSeverity) &&
    isDomain(s.lookalike)
  );
}

/**
 * Bring the user's collection in line with their sightings. Writes a new version
 * only when an object's content changes; expires indicators that left the set.
 * @param {any} feed IntelFeed document or lean row
 * @param {{ now?: Date }} [opts]
 * @returns {Promise<{ written: number, expired: number, pruned: number }>}
 */
async function syncFeed(feed, { now = new Date() } = {}) {
  const userId = feed.userId;
  const minSeverity = feed.minSeverity || "medium";
  const pruned = (await StixObject.deleteMany({ userId, pruneAt: { $ne: null, $lte: now } }))
    .deletedCount;

  const domains = await Domain.find({ userId }, { name: 1, target: 1 }).lean();
  const domainById = new Map(domains.map((d) => [String(d._id), d]));
  const sightings = await Sighting.find(
    { userId, domainId: { $in: domains.map((d) => d._id) } },
    SIGHTING_FIELDS
  ).lean();
  const existing = new Map(
    (await StixObject.find({ userId }).lean()).map((row) => [row.stixId, row])
  );

  const ops = [];
  let expired = 0;
  const put = (object, extra = {}) => {
    const errors = validate(object);
    if (errors.length) {
      logger.error({ stixId: object.id, errors }, "stix object failed validation; not stored");
      return;
    }
    ops.push({
      updateOne: {
        filter: { userId, stixId: object.id },
        update: {
          $set: {
            type: object.type,
            fingerprint: fingerprint(object),
            version: object.modified || object.created,
            dateAdded: now,
            object,
            expired: false,
            pruneAt: null,
            ...extra,
          },
        },
        upsert: true,
      },
    });
  };

  for (const obj of [TLP_AMBER, producerIdentity()]) {
    const prev = existing.get(obj.id);
    if (!prev || prev.fingerprint !== fingerprint(obj)) put({ ...obj });
  }

  const wanted = new Set();
  for (const s of sightings) {
    if (!eligible(s, minSeverity)) continue;
    const id = indicatorId(userId, s._id);
    wanted.add(id);
    const prev = existing.get(id);
    const draft = indicatorFor({
      userId,
      sighting: s,
      domain: domainById.get(String(s.domainId)),
      created: prev ? prev.object.created : now,
      modified: now,
    });
    if (prev && !prev.expired && prev.fingerprint === fingerprint(draft)) continue;
    draft.modified = stixTime(nextModified(prev, now));
    put(draft, { sightingId: s._id });
  }

  for (const prev of existing.values()) {
    if (prev.type !== "indicator" || prev.expired || wanted.has(prev.stixId)) continue;
    const modified = nextModified(prev, now);
    const until = Math.max(now.getTime(), Date.parse(prev.object.valid_from) + 1);
    const object = { ...prev.object, modified: stixTime(modified), valid_until: stixTime(until) };
    put(object, { expired: true, pruneAt: new Date(now.getTime() + PRUNE_AFTER_MS) });
    expired += 1;
  }

  if (ops.length) await StixObject.bulkWrite(ops, { ordered: false });
  await IntelFeed.updateOne({ _id: feed._id }, { $set: { syncedAt: now } });
  if (feed.set) feed.syncedAt = now;
  return { written: ops.length, expired, pruned };
}

module.exports = { syncFeed, PRUNE_AFTER_MS };
