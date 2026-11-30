const { compare, hashExcerpt } = require("./severity");

/**
 * @typedef {{ source: string, sourceRef: string, excerpt: string, matchedTerms: string[], severity: string, link?: string }} MentionCandidate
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
 * Persist mention candidates for one domain and raise a `leak_mention` event for
 * each one that is new or whose excerpt changed (spec 7.5). "New or changed" is
 * decided by one conditional upsert per candidate, filtered on a different
 * excerpt hash, so two writers racing on the same item raise one event: the
 * loser either matches nothing and hits the unique `{ domainId, sourceRef }`
 * index (E11000) or finds the hash already written. A changed excerpt re-opens
 * a dismissed mention; the stored severity is never lowered.
 * @param {any} domain
 * @param {MentionCandidate[]} candidates
 * @param {{ models: any, now?: Date, baseline?: boolean }} opts
 * @returns {Promise<{ mentions: number, events: number }>}
 */
async function writeMentions(domain, candidates, { models, now = new Date(), baseline = false }) {
  const { Mention, Event } = models;
  if (!candidates.length) return { mentions: 0, events: 0 };
  const stored = await Mention.find(
    { domainId: domain._id, sourceRef: { $in: candidates.map((c) => c.sourceRef) } },
    { sourceRef: 1, severity: 1 }
  ).lean();
  const storedByRef = new Map(stored.map((m) => [m.sourceRef, m]));

  const events = [];
  let mentions = 0;
  let failure = null;
  for (const c of candidates) {
    const excerptHash = hashExcerpt(c.excerpt);
    const prev = storedByRef.get(c.sourceRef);
    const severity = prev && compare(prev.severity, c.severity) > 0 ? prev.severity : c.severity;
    /** @type {Record<string, any>} */
    const fields = {
      state: "open",
      lastSeenAt: now,
      excerpt: c.excerpt,
      excerptHash,
      matchedTerms: c.matchedTerms,
      severity,
    };
    if (c.link) fields.link = c.link;
    let res;
    try {
      res = await Mention.updateOne(
        { domainId: domain._id, sourceRef: c.sourceRef, excerptHash: { $ne: excerptHash } },
        {
          $set: fields,
          $setOnInsert: {
            userId: domain.userId,
            domainId: domain._id,
            source: c.source,
            firstSeenAt: now,
          },
        },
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
    let mentionId = res.upsertedId || prev?._id;
    if (!mentionId) {
      // Inserted by another writer after our read, then changed by this write.
      const row = await Mention.findOne(
        { domainId: domain._id, sourceRef: c.sourceRef },
        { _id: 1 }
      ).lean();
      mentionId = row?._id;
    }
    mentions += 1;
    const payload = leakEventPayload(c);
    events.push({
      userId: domain.userId,
      domainId: domain._id,
      mentionId,
      kind: "leak_mention",
      severity: c.severity,
      at: now,
      payload: baseline ? { ...payload, baseline: true } : payload,
    });
  }
  if (events.length) await Event.insertMany(events);
  if (failure) throw failure;
  return { mentions, events: events.length };
}

module.exports = { writeMentions, leakEventPayload };
