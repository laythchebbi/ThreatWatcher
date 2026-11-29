// Per-client domain counts for MSP billing (spec 2026-11-29-msp-console-design.md §4).
// No prices: the MSP multiplies by its own rate.
const { User, Domain } = require("../models");
const { MspDomainLog } = require("../models/msp");

const DAY_MS = 24 * 60 * 60 * 1000;

/** `YYYY-MM` → [start, end) in UTC, or null when malformed. */
function monthRange(month) {
  const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(month || ""));
  if (!m) return null;
  const start = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, 1));
  const end = new Date(Date.UTC(Number(m[1]), Number(m[2]), 1));
  return { start, end };
}

/**
 * Highest number of domains watched on any UTC day of the range. A domain counts on a day
 * when it existed at any moment of that day.
 * @param {{ addedAt: Date, removedAt?: Date|null }[]} spans
 */
function peak(spans, start, end) {
  let best = 0;
  for (let day = +start; day < +end; day += DAY_MS) {
    const dayEnd = day + DAY_MS;
    const n = spans.filter(
      (s) => +s.addedAt < dayEnd && (!s.removedAt || +s.removedAt > day)
    ).length;
    if (n > best) best = n;
  }
  return best;
}

/**
 * One row per client of the organisation.
 * @returns {Promise<{ clientId: string, clientName: string, clientRef: string, domainsNow: number, peakInMonth: number }[]>}
 */
async function billingRows(orgId, month, now = new Date()) {
  const range = monthRange(month);
  if (!range) throw new Error("bad month");
  const clients = await User.find({ kind: "workspace", mspId: orgId })
    .select("_id clientName clientRef")
    .sort({ clientName: 1 })
    .lean();
  const ids = clients.map((c) => c._id);
  const [live, removed] = await Promise.all([
    Domain.find({ userId: { $in: ids }, createdAt: { $lt: range.end } })
      .select("userId createdAt")
      .lean(),
    MspDomainLog.find({ orgId, addedAt: { $lt: range.end }, removedAt: { $gte: range.start } })
      .select("workspaceId addedAt removedAt")
      .lean(),
  ]);
  const nowCounts = await Domain.aggregate([
    { $match: { userId: { $in: ids } } },
    { $group: { _id: "$userId", n: { $sum: 1 } } },
  ]);
  const nowBy = new Map(nowCounts.map((r) => [String(r._id), r.n]));
  const end = new Date(Math.min(+range.end, +now + DAY_MS));
  return clients.map((c) => {
    const id = String(c._id);
    const spans = [
      ...live.filter((d) => String(d.userId) === id).map((d) => ({ addedAt: d.createdAt })),
      ...removed
        .filter((r) => String(r.workspaceId) === id)
        .map((r) => ({ addedAt: r.addedAt, removedAt: r.removedAt })),
    ];
    return {
      clientId: id,
      clientName: c.clientName || "",
      clientRef: c.clientRef || "",
      domainsNow: nowBy.get(id) || 0,
      peakInMonth: range.start < end ? peak(spans, range.start, end) : 0,
    };
  });
}

/** RFC 4180 field; a leading = + - @ is prefixed so spreadsheets never run it as a formula. */
function csvField(v) {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function billingCsv(rows) {
  const head = "client,client_ref,domains_now,peak_domains_in_month";
  const body = rows.map((r) =>
    [r.clientName, r.clientRef, r.domainsNow, r.peakInMonth].map(csvField).join(",")
  );
  return [head, ...body].join("\n") + "\n";
}

module.exports = { monthRange, peak, billingRows, billingCsv, csvField };
