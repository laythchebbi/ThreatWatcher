const logger = require("../../logger");
const cases = require("./cases");

/**
 * The takedown timers: follow-ups to the next contact, then the 90-day recurrence watch.
 * Prepares drafts and reopens cases; never sends a report.
 * @param {{ intervalMs?: number, now?: () => Date }} [opts]
 */
function createTakedownTicker({ intervalMs = 15 * 60_000, now = () => new Date() } = {}) {
  let timer = null;
  let running = null;

  async function tick() {
    if (running) return running;
    running = (async () => {
      const at = now();
      const followUps = await cases.tickFollowUps({ now: at });
      const recurrence = await cases.tickRecurrence({ now: at });
      if (followUps || recurrence) logger.info({ followUps, recurrence }, "takedown tick");
      return { followUps, recurrence };
    })().finally(() => {
      running = null;
    });
    return running;
  }

  const safeTick = () => tick().catch((err) => logger.error({ err }, "takedown tick failed"));

  function start() {
    if (timer) return;
    timer = setInterval(safeTick, intervalMs);
    timer.unref();
    safeTick();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (running) await running.catch(() => {});
  }

  return { start, stop, tick };
}

module.exports = { createTakedownTicker };
