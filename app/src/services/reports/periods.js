// Report periods: calendar months and quarters in the user's time zone.

const CADENCES = ["monthly", "quarterly"];
const DUE_HOUR = 8; // local time on the first day after the period

/** Wall-clock parts of an instant in a time zone. */
function localParts(date, tz) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    hourCycle: "h23",
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    second: "numeric",
  }).formatToParts(date);
  const get = (t) => Number(parts.find((p) => p.type === t)?.value);
  return {
    year: get("year"),
    month: get("month"),
    day: get("day"),
    hour: get("hour"),
    minute: get("minute"),
    second: get("second"),
  };
}

/** Offset of `tz` from UTC at an instant, in milliseconds (local minus UTC). */
function offsetMs(ms, tz) {
  const p = localParts(new Date(ms), tz);
  const wall = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  return wall - Math.floor(ms / 1000) * 1000;
}

/** The instant when the clock in `tz` shows year-month-day hour:00 (month 1..12). */
function zonedTime(year, month, day, hour, tz) {
  const wall = Date.UTC(year, month - 1, day, hour);
  let t = wall - offsetMs(wall, tz);
  const again = wall - offsetMs(t, tz);
  if (again !== t) t = again;
  return new Date(t);
}

/** Add `n` months to a (year, month) pair. */
function addMonths(year, month, n) {
  const i = year * 12 + (month - 1) + n;
  return { year: Math.floor(i / 12), month: (i % 12) + 1 };
}

/**
 * @param {"monthly"|"quarterly"} cadence
 * @param {number} year @param {number} first first month of the period (1..12)
 * @param {string} tz
 */
function makePeriod(cadence, year, first, tz) {
  const months = cadence === "quarterly" ? 3 : 1;
  const next = addMonths(year, first, months);
  const quarter = Math.floor((first - 1) / 3) + 1;
  return {
    cadence,
    key:
      cadence === "quarterly" ? `${year}-Q${quarter}` : `${year}-${String(first).padStart(2, "0")}`,
    year,
    month: first,
    quarter,
    months,
    start: zonedTime(year, first, 1, 0, tz),
    end: zonedTime(next.year, next.month, 1, 0, tz),
    tz,
  };
}

/** The last month or quarter that has fully ended, in `tz`, at `now`. */
function lastCompletePeriod(cadence, now, tz) {
  const lp = localParts(now, tz);
  if (cadence === "quarterly") {
    const currentFirst = Math.floor((lp.month - 1) / 3) * 3 + 1;
    const prev = addMonths(lp.year, currentFirst, -3);
    return makePeriod("quarterly", prev.year, prev.month, tz);
  }
  const prev = addMonths(lp.year, lp.month, -1);
  return makePeriod("monthly", prev.year, prev.month, tz);
}

/** "2026-11" or "2026-Q4" back to a period; null when the key is malformed. */
function periodFromKey(key, tz) {
  const m = /^(\d{4})-(\d{2})$/.exec(String(key));
  if (m) {
    const month = Number(m[2]);
    if (month < 1 || month > 12) return null;
    return makePeriod("monthly", Number(m[1]), month, tz);
  }
  const q = /^(\d{4})-Q([1-4])$/.exec(String(key));
  if (q) return makePeriod("quarterly", Number(q[1]), (Number(q[2]) - 1) * 3 + 1, tz);
  return null;
}

/** 08:00 local on the first day after the period. */
function reportDueAt(period) {
  const next = addMonths(period.year, period.month, period.months);
  return zonedTime(next.year, next.month, 1, DUE_HOUR, period.tz);
}

/**
 * The period to send now, or null.
 * @param {any} user @param {Date} now
 */
function isDue(user, now) {
  const cadence = user.reports?.cadence;
  if (!CADENCES.includes(cadence) || !user.emailVerifiedAt) return null;
  const period = lastCompletePeriod(cadence, now, user.timezone || "UTC");
  if (period.key === user.reports.lastPeriod) return null;
  if (now < reportDueAt(period)) return null;
  return period;
}

module.exports = {
  CADENCES,
  localParts,
  zonedTime,
  lastCompletePeriod,
  periodFromKey,
  reportDueAt,
  isDue,
};
