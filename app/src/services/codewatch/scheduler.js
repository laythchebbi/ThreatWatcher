const logger = require("../../logger");
const CodeWatch = require("../../models/codeWatch");
const { runCodeWatch } = require("./run");

const CLAIM_EXPIRY_MS = 30 * 60 * 1000;

/**
 * Atomically claim one enabled, due watch. A claim older than 30 minutes is treated as
 * abandoned (crash mid-run) and can be retaken.
 * @returns {Promise<any>} the claimed CodeWatch document, or null
 */
function claimWatch(now) {
  return CodeWatch.findOneAndUpdate(
    {
      enabled: true,
      nextRunAt: { $ne: null, $lte: now },
      $or: [
        { runningSince: null },
        { runningSince: { $lt: new Date(now.getTime() - CLAIM_EXPIRY_MS) } },
      ],
    },
    { $set: { runningSince: now } },
    { sort: { nextRunAt: 1 }, new: true }
  );
}

/**
 * One watch at a time: the sources' buckets are shared, so running accounts in parallel would
 * only queue on them. Every `intervalMs` a tick claims and runs at most one watch.
 * @param {{ run?: Function, deps?: object, intervalMs?: number, now?: () => Date }} opts
 */
function createCodeWatchScheduler({
  run = runCodeWatch,
  deps = {},
  intervalMs = 60_000,
  now = () => new Date(),
} = {}) {
  let timer = null;
  let current = null;

  async function tick() {
    if (current) return 0;
    const watch = await claimWatch(now());
    if (!watch) return 0;
    current = Promise.resolve(run(watch, { ...deps, now: now() }))
      .catch((err) => logger.error({ err }, "code watch crashed"))
      .finally(() => {
        current = null;
      });
    await current;
    return 1;
  }

  function start() {
    if (timer) return;
    const safeTick = () => tick().catch((err) => logger.error({ err }, "code watch tick failed"));
    timer = setInterval(safeTick, intervalMs);
    timer.unref();
    safeTick();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (current) await current;
  }

  return { start, stop, tick };
}

module.exports = { claimWatch, createCodeWatchScheduler, CLAIM_EXPIRY_MS };
