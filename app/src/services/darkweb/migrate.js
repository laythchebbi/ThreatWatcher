"use strict";
// One-off, idempotent cleanup of onion addresses stored before sources were
// generalised. Customer-visible fields must never hold one. Only rows that
// contain ".onion" are read, one at a time through a cursor.

const { itemRef, isOnionHost, redactOnion } = require("./refs");
const { hashExcerpt } = require("../watch/severity");

const ONION = /\.onion/i;
const LEGACY_PREFIX = "darkweb:";

/** @param {string} url */
function isOnionUrl(url) {
  try {
    return isOnionHost(new URL(url).hostname);
  } catch {
    return redactOnion(url) !== url;
  }
}

/**
 * @param {string | null | undefined} ref
 * @returns {string | null | undefined} the new ref, or the input when it needs no change
 */
function rewriteRef(ref) {
  if (typeof ref !== "string" || !ref.startsWith(LEGACY_PREFIX)) return ref;
  const url = ref.slice(LEGACY_PREFIX.length);
  return isOnionUrl(url) ? itemRef({ pageUrl: url }) : ref;
}

const legacyRef = /^darkweb:.*\.onion/i;

/**
 * Move `row` to `newRef`; when the unique key already holds a row, keep the one
 * seen last and delete the other.
 * @param {any} Model
 * @param {any} row
 * @param {string} field
 * @param {Record<string, any>} scope the other fields of the unique key
 * @param {string} newRef
 * @param {Record<string, any>} extra other fields to set on the surviving row
 */
async function moveRef(Model, row, field, scope, newRef, extra) {
  const clash = await Model.findOne({ ...scope, [field]: newRef, _id: { $ne: row._id } }).lean();
  if (clash) {
    const rowIsNewer =
      new Date(row.lastSeenAt).getTime() > new Date(clash.lastSeenAt).getTime() ||
      (new Date(row.lastSeenAt).getTime() === new Date(clash.lastSeenAt).getTime() &&
        String(row._id) > String(clash._id));
    if (!rowIsNewer) {
      await Model.deleteOne({ _id: row._id });
      return;
    }
    await Model.deleteOne({ _id: clash._id });
  }
  await Model.updateOne({ _id: row._id }, { $set: { [field]: newRef, ...extra } });
}

/**
 * @param {{ models: any }} deps
 * @returns {Promise<{ mentions: number, events: number, personMatches: number, actions: number }>}
 */
async function runOnionMigration({ models }) {
  // PersonMatch is not in the models index (people watch loads it directly).
  const { Mention, Event, ActionLog } = models;
  const PersonMatch = models.PersonMatch || require("../../models/personMatch");
  const counts = { mentions: 0, events: 0, personMatches: 0, actions: 0 };

  for await (const row of Mention.find({
    $or: [{ sourceRef: legacyRef }, { excerpt: ONION }],
  }).cursor()) {
    const ref = rewriteRef(row.sourceRef);
    const excerpt = redactOnion(row.excerpt);
    const refChanged = ref !== row.sourceRef;
    if (!refChanged && excerpt === row.excerpt) continue;
    const extra = excerpt === row.excerpt ? {} : { excerpt, excerptHash: hashExcerpt(excerpt) };
    const plain = row.toObject();
    if (refChanged) {
      await moveRef(Mention, plain, "sourceRef", { domainId: plain.domainId }, String(ref), extra);
    } else {
      await Mention.updateOne({ _id: row._id }, { $set: extra });
    }
    counts.mentions++;
  }

  for await (const row of Event.find({
    kind: "leak_mention",
    $or: [{ "payload.sourceRef": legacyRef }, { "payload.excerpt": ONION }],
  }).cursor()) {
    const payload = row.payload || {};
    const set = {};
    const ref = rewriteRef(payload.sourceRef);
    if (ref !== payload.sourceRef) set["payload.sourceRef"] = ref;
    const excerpt = redactOnion(payload.excerpt);
    if (typeof payload.excerpt === "string" && excerpt !== payload.excerpt)
      set["payload.excerpt"] = excerpt;
    if (!Object.keys(set).length) continue;
    await Event.updateOne({ _id: row._id }, { $set: set });
    counts.events++;
  }

  for await (const row of PersonMatch.find({
    source: "leak",
    $or: [{ ref: legacyRef }, { excerpt: ONION }],
  }).cursor()) {
    const ref = rewriteRef(row.ref);
    const excerpt = redactOnion(row.excerpt);
    const refChanged = ref !== row.ref;
    if (!refChanged && excerpt === row.excerpt) continue;
    const extra = excerpt === row.excerpt ? {} : { excerpt };
    if (refChanged) {
      const plain = row.toObject();
      await moveRef(
        PersonMatch,
        plain,
        "ref",
        { personId: plain.personId, source: "leak" },
        String(ref),
        extra
      );
    } else {
      await PersonMatch.updateOne({ _id: row._id }, { $set: extra });
    }
    counts.personMatches++;
  }

  for await (const row of ActionLog.find({ subject: "mention", label: legacyRef }).cursor()) {
    const label = rewriteRef(row.label);
    if (label === row.label) continue;
    await ActionLog.updateOne({ _id: row._id }, { $set: { label } });
    counts.actions++;
  }

  return counts;
}

module.exports = { runOnionMigration, rewriteRef };
