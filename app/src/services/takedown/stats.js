const TakedownCase = require("../../models/takedownCase");

function median(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

const within = (d, start, end) => Boolean(d) && d >= start && d < end;

/**
 * Takedown numbers for a period, in the shape the scheduled report (feature #6) reads:
 * reports sent, removals, refusals, cases open at the end, and the median hours to removal.
 * @param {{ userId: any, domainIds?: any[], start: Date, end: Date }} q
 */
async function takedownStats({ userId, domainIds, start, end }) {
  const filter = { userId, ...(domainIds ? { domainId: { $in: domainIds } } : {}) };
  const list = await TakedownCase.find(filter).lean();
  const reports = list.flatMap((c) => c.reports || []);
  const removals = list.flatMap((c) => c.removals || []).filter((r) => within(r.at, start, end));
  return {
    reported: reports.filter((r) => within(r.sentAt, start, end)).length,
    removed: removals.length,
    refused: reports.filter((r) => r.status === "refused" && within(r.resolvedAt, start, end))
      .length,
    open: list.filter((c) => c.openedAt < end && c.state === "open").length,
    medianHoursToRemoval: median(removals.map((r) => r.hours).filter((h) => typeof h === "number")),
  };
}

module.exports = { takedownStats };
