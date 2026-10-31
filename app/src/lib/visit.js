/** A visit ends after 30 idle minutes; lastSeenAt is written at most once a minute. */
const IDLE_MS = 30 * 60_000;
const THROTTLE_MS = 60_000;

/**
 * What to write to the user for a request at `now`, or null when nothing changes.
 * When a new visit starts, prevVisitAt becomes the end of the previous visit, which
 * is what "new since your last visit" compares against.
 * @param {{ lastSeenAt?: Date | null }} user
 * @param {Date} now
 * @returns {null | { lastSeenAt: Date, prevVisitAt?: Date }}
 */
function touchVisit(user, now) {
  const last = user.lastSeenAt ? new Date(user.lastSeenAt) : null;
  if (!last) return { lastSeenAt: now };
  const idle = now.getTime() - last.getTime();
  if (idle < THROTTLE_MS) return null;
  if (idle >= IDLE_MS) return { lastSeenAt: now, prevVisitAt: last };
  return { lastSeenAt: now };
}

module.exports = { touchVisit, IDLE_MS, THROTTLE_MS };
