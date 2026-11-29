const logger = require("../../logger");
const { IntelFeed } = require("../../models");
const { syncFeed } = require("./feed-sync");
const { pushEvents } = require("./logs-ingestion");
const { pushIndicators } = require("./sentinel-stix");

/**
 * Sentinel delivery, every 5 minutes: for each feed with a push switched on,
 * sync its collection, then push events, then indicators. One run at a time;
 * one feed's failure is logged and the next feed still runs.
 * @param {{ intervalMs?: number, fetch?: typeof fetch, getToken?: Function, now?: () => Date }} [opts]
 */
function createIntelJob({
  intervalMs = 5 * 60_000,
  fetch: doFetch,
  getToken,
  now = () => new Date(),
} = {}) {
  /** @type {NodeJS.Timeout|null} */
  let timer = null;
  /** @type {Promise<any>|null} */
  let running = null;
  const deps = {
    ...(doFetch ? { fetch: doFetch } : {}),
    ...(getToken ? { getToken } : {}),
  };

  async function run() {
    const list = await IntelFeed.find({
      $or: [{ "sentinel.eventsEnabled": true }, { "sentinel.indicatorsEnabled": true }],
    });
    for (const feed of list) {
      try {
        await syncFeed(feed, { now: now() });
        await pushEvents(feed, { ...deps, now });
        await pushIndicators(feed, deps);
      } catch (err) {
        logger.error(
          { err: { message: err.message }, feedId: String(feed._id) },
          "intel push failed"
        );
      }
    }
    return { feeds: list.length };
  }

  /** @returns {Promise<{ feeds?: number, skipped?: boolean }>} */
  function tick() {
    if (running) return Promise.resolve({ skipped: true });
    running = run().finally(() => {
      running = null;
    });
    return running;
  }

  function start() {
    if (timer) return;
    timer = setInterval(
      () => tick().catch((err) => logger.error({ err }, "intel tick failed")),
      intervalMs
    );
    timer.unref();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (running) await running.catch(() => {});
  }

  return { tick, start, stop };
}

module.exports = { createIntelJob };
