// Runs due tenant checks once a minute, one link at a time, never two ticks at once.
const logger = require("../../logger");
const TenantLink = require("../../models/tenantLink");

const HOUR = 60 * 60 * 1000;

/**
 * @param {{ run: (link: any, deps: { graph: any, now: Date }) => Promise<any>,
 *   graphFor: (link: any) => any, now?: () => Date, tickMs?: number, batch?: number }} o
 */
function createTenantScheduler({
  run,
  graphFor,
  now = () => new Date(),
  tickMs = 60_000,
  batch = 5,
}) {
  /** @type {Promise<void>|null} */
  let current = null;
  /** @type {NodeJS.Timeout|null} */
  let timer = null;

  async function work() {
    const at = now();
    const due = await TenantLink.find({ nextCheckAt: { $lte: at } })
      .sort({ nextCheckAt: 1 })
      .limit(batch);
    for (const link of due) {
      try {
        await run(link, { graph: graphFor(link), now: at });
      } catch (err) {
        logger.warn(
          { err: { message: err.message }, tenantLink: String(link._id) },
          "tenant check failed"
        );
        await TenantLink.updateOne(
          { _id: link._id },
          {
            $set: {
              nextCheckAt: new Date(at.getTime() + HOUR),
              lastError: String(err.message).slice(0, 300),
            },
          }
        );
      }
    }
  }

  function tick() {
    if (current) return Promise.resolve();
    current = work()
      .catch((err) => logger.warn({ err: { message: err.message } }, "tenant tick failed"))
      .finally(() => {
        current = null;
      });
    return current;
  }

  return {
    tick,
    start() {
      timer = setInterval(tick, tickMs);
      timer.unref();
    },
    async stop() {
      if (timer) clearInterval(timer);
      timer = null;
      if (current) await current;
    },
  };
}

module.exports = { createTenantScheduler };
