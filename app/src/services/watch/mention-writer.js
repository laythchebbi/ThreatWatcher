const { Types } = require("mongoose");
const { LEVELS, hashExcerpt } = require("./severity");

/**
 * @typedef {{ source: string, sourceRef: string, excerpt: string, matchedTerms: string[], severity: string, link?: string, excerptHash?: string }} MentionCandidate
 *   `excerptHash`, when set, replaces the exact hash of `excerpt` (web and onion pages).
 */

/** Payload of a `leak_mention` event (without the baseline flag). */
function leakEventPayload(c) {
  return {
    source: c.source,
    sourceRef: c.sourceRef,
    matchedTerms: c.matchedTerms,
    excerpt: String(c.excerpt).slice(0, 240),
  };
}

const isDuplicateKey = (err) => Boolean(err) && /** @type {any} */ (err).code === 11000;

/**
 * Update pipeline for one candidate. The severity is the higher of the stored one
 * and the candidate's, computed by the server inside the same conditional write,
 * so a concurrent or earlier write is never lowered. Every caller-derived string
 * goes through `$literal` (an excerpt starting with "$" would otherwise be read as
 * a field path), and ids and dates are typed here because Mongoose does not cast
 * pipeline updates. `domainId` and `sourceRef` on insert come from the filter's
 * equality fields.
 * @param {any} domain
 * @param {MentionCandidate} c
 * @param {string} excerptHash
 * @param {Date} now
 */
function mentionPipeline(domain, c, excerptHash, now) {
  const levels = { $literal: LEVELS };
  const candidateSeverity = { $literal: c.severity };
  /** @type {Record<string, any>} */
  const set = {
    userId: { $ifNull: ["$userId", new Types.ObjectId(String(domain.userId))] },
    firstSeenAt: { $ifNull: ["$firstSeenAt", now] },
    createdAt: { $ifNull: ["$createdAt", now] },
    source: { $literal: c.source },
    state: { $literal: "open" },
    lastSeenAt: now,
    excerpt: { $literal: c.excerpt },
    excerptHash: { $literal: excerptHash },
    matchedTerms: { $literal: c.matchedTerms },
    severity: {
      $cond: [
        {
          $gt: [
            { $indexOfArray: [levels, "$severity"] },
            { $indexOfArray: [levels, candidateSeverity] },
          ],
        },
        "$severity",
        candidateSeverity,
      ],
    },
  };
  if (c.link) set.link = { $literal: c.link };
  return [{ $set: set }];
}

/**
 * Persist mention candidates for one domain and raise a `leak_mention` event for
 * each one that is new or whose excerpt changed (spec 7.5). "New or changed" is
 * decided by one conditional upsert per candidate, filtered on a different
 * excerpt hash, so two writers racing on the same item raise one event: the
 * loser either matches nothing and hits the unique `{ domainId, sourceRef }`
 * index (E11000) or finds the hash already written. A changed excerpt re-opens
 * a dismissed mention and takes the candidate's source; the stored severity is
 * never lowered.
 * @param {any} domain
 * @param {MentionCandidate[]} candidates
 * @param {{ models: any, now?: Date, baseline?: boolean }} opts
 * @returns {Promise<{ mentions: number, events: number }>}
 */
async function writeMentions(domain, candidates, { models, now = new Date(), baseline = false }) {
  const { Mention, Event } = models;
  if (!candidates.length) return { mentions: 0, events: 0 };
  const at = new Date(now);
  const domainId = new Types.ObjectId(String(domain._id));

  let mentions = 0;
  let events = 0;
  let failure = null;
  for (const c of candidates) {
    const excerptHash = c.excerptHash || hashExcerpt(c.excerpt);
    let res;
    try {
      res = await Mention.updateOne(
        { domainId, sourceRef: c.sourceRef, excerptHash: { $ne: excerptHash } },
        mentionPipeline(domain, c, excerptHash, at),
        { upsert: true }
      );
    } catch (err) {
      // Same hash already stored, or another writer inserted it first: no change.
      if (isDuplicateKey(err)) continue;
      // Keep going so rows already changed still get their events; rethrow after.
      failure ||= err;
      continue;
    }
    if (res.upsertedCount + res.modifiedCount === 0) continue;
    mentions += 1;
    // The event goes in right after its own write: the hash is already stored, so an
    // event held back for a later batch insert would be lost for good if that failed.
    try {
      let mentionId = res.upsertedId;
      if (!mentionId) {
        const row = await Mention.findOne({ domainId, sourceRef: c.sourceRef }, { _id: 1 }).lean();
        mentionId = row?._id;
      }
      const payload = leakEventPayload(c);
      await Event.create({
        userId: domain.userId,
        domainId: domain._id,
        mentionId,
        kind: "leak_mention",
        severity: c.severity,
        at,
        payload: baseline ? { ...payload, baseline: true } : payload,
      });
      events += 1;
    } catch (err) {
      failure ||= err;
    }
  }
  if (failure) throw failure;
  return { mentions, events };
}

module.exports = { writeMentions, leakEventPayload };
