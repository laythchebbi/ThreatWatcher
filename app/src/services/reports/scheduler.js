// Hourly report tick: copies new posture checks and sends the reports that are due.
const logger = require("../../logger");
const { runDueReports } = require("./deliver");

/**
 * @param {{ intervalMs?: number, now?: () => Date }} [opts]
 */
function createReportScheduler({ intervalMs = 60 * 60 * 1000, now = () => new Date() } = {}) {
  let timer = null;
  /** @type {Promise<unknown> | null} */
  let running = null;

  function tick() {
    if (running) return running.then(() => 0);
    const job = runDueReports(now()).finally(() => {
      running = null;
    });
    running = job;
    return job;
  }

  const safeTick = () => tick().catch((err) => logger.error({ err }, "report tick failed"));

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

module.exports = { createReportScheduler };
