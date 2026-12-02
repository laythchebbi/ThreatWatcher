/**
 * Read one user's records for the evidence export. Reads only; never loads an excerpt (a leak
 * excerpt may hold personal information, and evidence files travel).
 */

const DAY = 24 * 60 * 60 * 1000;
const DEFAULT_DAYS = 90;
const MAX_DAYS = 3 * 366;
/** Per collection; a larger period is cut and the summary says so. */
const MAX_ROWS = 20000;

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/** "2026-09-01" as midnight UTC, or null when it is not a real date. */
function parseDay(s) {
  if (typeof s !== "string" || !DATE_RE.test(s)) return null;
  const d = new Date(`${s}T00:00:00Z`);
  return Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== s ? null : d;
}

const dayLabel = (d) => d.toISOString().slice(0, 10);

/**
 * The period from the query string: `from` and `to` are days in UTC, both included. Without them,
 * the last 90 days up to today. Returns null for a bad date, a reversed period or one over three years.
 * @param {{ from?: unknown, to?: unknown }} q
 */
function parsePeriod(q, now = new Date()) {
  const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const lastDay = q.to === undefined || q.to === "" ? today : parseDay(q.to);
  if (!lastDay) return null;
  const from =
    q.from === undefined || q.from === ""
      ? new Date(lastDay.getTime() - DEFAULT_DAYS * DAY)
      : parseDay(q.from);
  if (!from) return null;
  const to = new Date(lastDay.getTime() + DAY);
  if (from >= to || to.getTime() - from.getTime() > MAX_DAYS * DAY) return null;
  return { from, to, fromLabel: dayLabel(from), toLabel: dayLabel(lastDay) };
}

/**
 * @param {any} models the mongoose models (src/models)
 * @param {any} userId
 * @param {{ from: Date, to: Date, fromLabel?: string, toLabel?: string }} period
 */
async function collect(models, userId, period) {
  const { Domain, Sighting, Event, Mention } = models;
  const range = { $gte: period.from, $lt: period.to };
  const [domains, sightings, events, mentions] = await Promise.all([
    Domain.find({ userId }).select("name kind posture target").lean(),
    Sighting.find({ userId, firstSeenAt: range })
      .select(
        "domainId lookalike firstSeenAt lastSeenAt baseline severity state dns cert.firstIssuedAt http.hasPasswordForm http.similarity"
      )
      .sort({ firstSeenAt: 1 })
      .limit(MAX_ROWS + 1)
      .lean(),
    Event.find({ userId, at: range })
      .select("-payload.excerpt -payload.before -payload.after")
      .sort({ at: 1 })
      .limit(MAX_ROWS + 1)
      .lean(),
    Mention.find({ userId, firstSeenAt: range })
      .select("-excerpt -excerptHash")
      .sort({ firstSeenAt: 1 })
      .limit(MAX_ROWS + 1)
      .lean(),
  ]);
  const truncated = [sightings, events, mentions].some((list) => list.length > MAX_ROWS);
  for (const list of [sightings, events, mentions]) list.length = Math.min(list.length, MAX_ROWS);

  // The outcome of an event is the current state of the lookalike or mention it is about.
  const sightingIds = events.filter((e) => e.sightingId).map((e) => e.sightingId);
  const mentionIds = events.filter((e) => e.mentionId).map((e) => e.mentionId);
  const [linkedSightings, linkedMentions] = await Promise.all([
    Sighting.find({ userId, _id: { $in: sightingIds } })
      .select("state")
      .lean(),
    Mention.find({ userId, _id: { $in: mentionIds } })
      .select("state")
      .lean(),
  ]);
  const states = new Map();
  for (const x of [...linkedSightings, ...linkedMentions]) states.set(String(x._id), x.state);

  return {
    period: {
      from: period.from,
      to: period.to,
      fromLabel: period.fromLabel || dayLabel(period.from),
      toLabel: period.toLabel || dayLabel(new Date(period.to.getTime() - DAY)),
    },
    domains,
    sightings,
    events,
    mentions,
    states,
    truncated,
  };
}

module.exports = { collect, parsePeriod, MAX_ROWS };
