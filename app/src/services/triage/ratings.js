/** Confirm or dismiss with a reason, retrain the customer's model, score the queue. */
const { Sighting, Rating, TriageModel, Domain } = require("../../models");
const { REASONS, LABELS } = require("../../models/rating");
const HttpError = require("../../lib/http-error");
const { featuresOf } = require("./features");
const { train, score } = require("./model");
const { sevRank } = require("../../lib/view-helpers");

const TRAIN_WINDOW = 2000;
const QUEUE_LIMIT = 200;

function checkVerdict(label, reason) {
  if (!LABELS.includes(label))
    throw new HttpError("rating_label", { status: 400, code: "rating_label" });
  if (!Object.hasOwn(REASONS[label], reason))
    throw new HttpError("rating_reason", { status: 400, code: "rating_reason" });
}

/** Retrain from the latest ratings and store the result. */
async function retrain(userId, now = new Date()) {
  const rows = await Rating.find({ userId }, { features: 1, label: 1 })
    .sort({ at: -1 })
    .limit(TRAIN_WINDOW)
    .lean();
  const examples = rows.map((r) => ({
    features: r.features || {},
    label: r.label === "confirmed" ? 1 : 0,
  }));
  const positives = examples.filter((e) => e.label === 1).length;
  const m = train(examples);
  const set = m
    ? { ...m, status: "ready", trainedAt: now }
    : {
        status: "learning",
        weights: null,
        bias: 0,
        n: examples.length,
        positives,
        negatives: examples.length - positives,
        agreed: 0,
        trainedAt: now,
      };
  await TriageModel.updateOne({ userId }, { $set: set }, { upsert: true });
}

/**
 * @param {any} user
 * @param {any} sighting
 * @param {any} domain
 * @param {{ label: string, reason: string }} verdict
 * @param {{ now?: Date }} [opts]
 */
async function rate(user, sighting, domain, { label, reason }, { now = new Date() } = {}) {
  checkVerdict(label, reason);
  await Rating.updateOne(
    { sightingId: sighting._id },
    {
      $set: {
        userId: user._id,
        domainId: domain._id,
        lookalike: sighting.lookalike,
        label,
        reason,
        features: featuresOf(sighting, domain),
        at: now,
      },
    },
    { upsert: true }
  );
  const update =
    label === "dismissed"
      ? { $set: { state: "dismissed", dismissedAtSeverity: sighting.severity } }
      : { $set: { state: "open" }, $unset: { suppressed: 1 } };
  await Sighting.updateOne({ _id: sighting._id }, update);
  await retrain(user._id, now);
}

/** Forget a rating; a dismissed sighting comes back to the queue. */
async function unrate(userId, sighting) {
  await Rating.deleteOne({ sightingId: sighting._id, userId });
  if (sighting.state === "dismissed")
    await Sighting.updateOne({ _id: sighting._id }, { $set: { state: "open" } });
  await retrain(userId);
}

/**
 * Open sightings, unrated first, likeliest threat first (by the model when it is ready,
 * else by severity), each with its score and the reasons for it.
 */
async function queue(userId) {
  const [model, sightings, domains] = await Promise.all([
    TriageModel.findOne({ userId }).lean(),
    Sighting.find({ userId, state: "open", inactive: { $ne: true } })
      .sort({ lastSeenAt: -1 })
      .limit(QUEUE_LIMIT)
      .lean(),
    Domain.find({ userId }).lean(),
  ]);
  const ratings = await Rating.find(
    { userId, sightingId: { $in: sightings.map((s) => s._id) } },
    { sightingId: 1, label: 1, reason: 1, at: 1 }
  ).lean();
  const ratingBy = new Map(ratings.map((r) => [String(r.sightingId), r]));
  const domainBy = new Map(domains.map((d) => [String(d._id), d]));
  const usable = model && model.status === "ready" ? model : null;
  const rows = sightings.map((s) => {
    const domain = domainBy.get(String(s.domainId));
    return {
      sighting: s,
      domain,
      rating: ratingBy.get(String(s._id)) || null,
      score: score(usable, featuresOf(s, domain)),
    };
  });
  rows.sort(
    (a, b) =>
      Number(Boolean(a.rating)) - Number(Boolean(b.rating)) ||
      (b.score?.p ?? 0) - (a.score?.p ?? 0) ||
      sevRank(b.sighting.severity) - sevRank(a.sighting.severity)
  );
  return { model, rows };
}

module.exports = { rate, unrate, retrain, queue, checkVerdict, REASONS };
