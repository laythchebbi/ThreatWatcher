/**
 * Date arithmetic for the evidence export, all in UTC.
 *
 * NIS2, Directive (EU) 2022/2555, Article 23(4): early warning within 24 hours of becoming aware
 * of a significant incident, incident notification within 72 hours, final report not later than
 * one month after the incident notification was submitted. The export does not know when (or
 * whether) a notification went out, so the final report date assumes it went out at the 72 hour
 * mark: the latest date, measured from the detection.
 */

const HOUR = 60 * 60 * 1000;

const daysInMonthUtc = (year, month) => new Date(Date.UTC(year, month + 1, 0)).getUTCDate();

/** Same day and time next month; the 31st becomes the month's last day. */
function addMonthUtc(d) {
  const y = d.getUTCFullYear();
  const m = d.getUTCMonth() + 1;
  const day = Math.min(d.getUTCDate(), daysInMonthUtc(y, m));
  const out = new Date(d);
  out.setUTCDate(1);
  out.setUTCMonth(m);
  out.setUTCDate(day);
  return out;
}

/** Same day and time `n` years later; 29 February becomes 28 February. */
function addYearsUtc(d, n) {
  const y = d.getUTCFullYear() + n;
  const m = d.getUTCMonth();
  const out = new Date(d);
  out.setUTCDate(1);
  out.setUTCFullYear(y);
  out.setUTCDate(Math.min(d.getUTCDate(), daysInMonthUtc(y, m)));
  return out;
}

/** @param {Date} at the detection time, standing in for "became aware" */
function nis2Deadlines(at) {
  const t = new Date(at).getTime();
  const notification = new Date(t + 72 * HOUR);
  return {
    earlyWarning: new Date(t + 24 * HOUR),
    notification,
    finalReport: addMonthUtc(notification),
  };
}

module.exports = { nis2Deadlines, addMonthUtc, addYearsUtc };
