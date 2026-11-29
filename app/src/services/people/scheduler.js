// In-process scheduler for the executive name watch: claim due people, run them, purge.
const logger = require("../../logger");
const WatchedPerson = require("../../models/watchedPerson");
const { purgeMatches } = require("./retention");

const CLAIM_EXPIRY_MS = 20 * 60 * 1000;

/** Atomically claim one due person; a claim older than 20 minutes is abandoned. */
function claimPerson(now) {
  return WatchedPerson.findOneAndUpdate(
    {
      nextRunAt: { $lte: now },
      $or: [
        { runningSince: null },
        { runningSince: { $lt: new Date(now.getTime() - CLAIM_EXPIRY_MS) } },
      ],
    },
    { $set: { runningSince: now } },
    { sort: { nextRunAt: 1 }, new: true }
  ).lean();
}

/**
 * @param {{ runPersonWatch: Function, deps: object, concurrency?: number, intervalMs?: number, now?: () => Date }} opts
 */
function createPeopleScheduler({
  runPersonWatch,
  deps,
  concurrency = 2,
  intervalMs = 5 * 60_000,
  now = () => new Date(),
}) {
  const running = new Set();
  let timer = null;

  async function tick() {
    const purged = await purgeMatches({ now: now() });
    if (purged.expired || purged.orphans) logger.info(purged, "person matches purged");
    let started = 0;
    while (running.size < concurrency) {
      const person = await claimPerson(now());
      if (!person) break;
      const personId = String(person._id);
      const job = Promise.resolve()
        .then(() => runPersonWatch(person, { ...deps, now: now() }))
        .catch((err) =>
          logger.error({ personId, err: { name: err?.name } }, "person watch crashed")
        )
        .finally(() => running.delete(job));
      running.add(job);
      started += 1;
      if (running.size >= concurrency) await Promise.race(running);
    }
    return started;
  }

  function start() {
    if (timer) return;
    const run = () => tick().catch(() => logger.error("people scheduler tick failed"));
    timer = setInterval(run, intervalMs);
    timer.unref();
    run();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    await Promise.allSettled([...running]);
  }

  return { start, stop, tick };
}

module.exports = { claimPerson, createPeopleScheduler, CLAIM_EXPIRY_MS };
