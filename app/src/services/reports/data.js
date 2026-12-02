// Everything a report says, as one plain object. The PDF and CSV renderers read only this
// object, so what the shareable edition leaves out here cannot reach either file.
const { Domain, Sighting, Event, Mention, ActionLog } = require("../../models");
const { postureTrend, snapshotPostures } = require("./posture-history");
const { LEAK_SOURCES } = require("../../lib/leak-sources");
const { takedownStats } = require("./takedowns");

const SEV_ORDER = ["critical", "high", "medium", "low"];
const H = 3600_000;

/** Median of a list of numbers (null when empty). */
function median(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

/** Nearest-rank percentile (null when empty). */
function percentile(xs, p) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.max(0, Math.ceil(p * s.length) - 1)];
}

const round1 = (x) => (x == null ? null : Math.round(x * 10) / 10);

/** Hours from registration to first sighting, or null when unknown or out of order. */
function detectHours(s) {
  const reg = s.rdap?.registeredAt;
  if (!reg || !s.firstSeenAt) return null;
  const h = (new Date(s.firstSeenAt).getTime() - new Date(reg).getTime()) / H;
  return h >= 0 ? round1(h) : null;
}

function detectionStats(rows) {
  const hours = rows.map((r) => r.detectHours).filter((h) => h != null);
  const buckets = { day: 0, week: 0, month: 0, over: 0 };
  for (const h of hours) {
    if (h < 24) buckets.day += 1;
    else if (h < 7 * 24) buckets.week += 1;
    else if (h < 30 * 24) buckets.month += 1;
    else buckets.over += 1;
  }
  return {
    known: hours.length,
    total: rows.length,
    medianHours: round1(median(hours)),
    p90Hours: round1(percentile(hours, 0.9)),
    within24h: buckets.day,
    buckets,
  };
}

/** Count actions in the period by type, for one subject kind. */
async function countActions(userId, domainIds, subject, kinds, start, end) {
  const out = Object.fromEntries(kinds.map((k) => [k, 0]));
  const rows = await ActionLog.aggregate([
    {
      $match: {
        userId,
        domainId: { $in: domainIds },
        subject,
        action: { $in: kinds },
        at: { $gte: start, $lt: end },
      },
    },
    { $group: { _id: "$action", n: { $sum: 1 } } },
  ]);
  for (const r of rows) out[r._id] = r.n;
  return out;
}

/**
 * @param {{ user: any, period: any, edition: "full"|"shareable", lang: "en"|"fr", now?: Date }} opts
 */
async function buildReport({ user, period, edition, lang, now = new Date() }) {
  const { start, end } = period;
  const userId = user._id;
  const full = edition === "full";

  await snapshotPostures({ userId });
  const domains = await Domain.find({ userId }).sort({ target: 1, name: 1 }).lean();
  const domainIds = domains.map((d) => d._id);
  const nameOf = new Map(domains.map((d) => [String(d._id), d.name]));

  const sightings = await Sighting.find({
    userId,
    domainId: { $in: domainIds },
    baseline: { $ne: true },
    firstSeenAt: { $gte: start, $lt: end },
  }).lean();

  const rows = sightings
    .map((s) => ({
      domain: nameOf.get(String(s.domainId)),
      lookalike: s.lookalike,
      severity: s.severity || "low",
      firstSeenAt: s.firstSeenAt,
      registeredAt: s.rdap?.registeredAt || null,
      detectHours: detectHours(s),
      registrar: s.rdap?.registrar || "",
      resolves: Boolean(s.dns?.resolves && !s.inactive),
      loginForm: Boolean(s.http?.hasPasswordForm),
      state: s.state || "open",
    }))
    .sort(
      (a, b) =>
        SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) ||
        a.firstSeenAt.getTime() - b.firstSeenAt.getTime() ||
        a.lookalike.localeCompare(b.lookalike)
    );

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of rows) bySeverity[r.severity] += 1;
  const isSevere = (r) => r.severity === "high" || r.severity === "critical";

  const gone = await Event.distinct("sightingId", {
    userId,
    domainId: { $in: domainIds },
    kind: "gone",
    at: { $gte: start, $lt: end },
  });

  const perDomain = domains.map((d) => {
    const mine = rows.filter((r) => r.domain === d.name);
    return {
      domain: d.name,
      new: mine.length,
      severe: mine.filter(isSevere).length,
      live: mine.filter((r) => r.resolves).length,
      medianDetectHours: round1(median(mine.map((r) => r.detectHours).filter((h) => h != null))),
    };
  });

  const stateToday = { open: 0, dismissed: 0, ignored: 0 };
  for (const r of rows) stateToday[r.state] = (stateToday[r.state] || 0) + 1;

  /** @type {any} */
  const actions = {
    sightings: await countActions(
      userId,
      domainIds,
      "sighting",
      ["dismiss", "ignore", "reopen"],
      start,
      end
    ),
    stateToday,
  };

  /** @type {any} */
  const report = {
    edition,
    lang,
    period,
    generatedAt: now,
    account: { company: user.company || null, email: user.email, timezone: period.tz },
    domains: domains.map((d) => ({ name: d.name, target: d.target ?? null })),
    lookalikes: {
      total: rows.length,
      bySeverity,
      severe: rows.filter(isSevere).length,
      liveNow: rows.filter((r) => r.resolves).length,
      stoppedResolving: gone.filter(Boolean).length,
      perDomain,
      rows,
    },
    detection: detectionStats(rows),
    takedowns: await takedownStats({ userId, domainIds, start, end }),
    posture: await postureTrend(domains, start, end),
    actions,
  };

  if (full) {
    actions.mentions = await countActions(
      userId,
      domainIds,
      "mention",
      ["dismiss", "reopen"],
      start,
      end
    );
    const mentions = await Mention.find({
      userId,
      domainId: { $in: domainIds },
      firstSeenAt: { $gte: start, $lt: end },
    }).lean();
    const leakRows = mentions
      .map((x) => ({
        domain: nameOf.get(String(x.domainId)),
        source: x.source,
        sourceRef: x.sourceRef,
        firstSeenAt: x.firstSeenAt,
        severity: x.severity || "medium",
        matchedTerms: x.matchedTerms || [],
        state: x.state || "open",
      }))
      .sort(
        (a, b) =>
          SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity) ||
          a.firstSeenAt.getTime() - b.firstSeenAt.getTime()
      );
    report.leaks = {
      total: leakRows.length,
      bySource: Object.fromEntries(
        LEAK_SOURCES.map((s) => [s, leakRows.filter((x) => x.source === s).length])
      ),
      rows: leakRows,
    };
  }
  return report;
}

module.exports = { buildReport, median, percentile };
