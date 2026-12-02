const logger = require("../../logger");
const { Domain, AiWatchState, AiWatchRun, AdvisorCandidate } = require("../../models");
const { runAiWatch: defaultRun } = require("./run");

const CLAIM_EXPIRY_MS = 30 * 60 * 1000;
const JITTER_MS = 6 * 3600_000; // spread domains added together over a quarter day
const DAY_MS = 24 * 3600_000;
const MAX_PER_TICK = 10;

/** Domain rows exist for every own domain; orphans of deleted domains go. */
async function syncStates(now) {
  const all = await Domain.find({}, { userId: 1, kind: 1 }).lean();
  const ids = all.map((d) => d._id);
  const domains = all.filter((d) => /** @type {any} */ (d).kind !== "supplier");
  if (domains.length) {
    await AiWatchState.bulkWrite(
      domains.map((d) => ({
        updateOne: {
          filter: { domainId: d._id },
          update: { $setOnInsert: { userId: d.userId, nextRunAt: now } },
          upsert: true,
        },
      })),
      { ordered: false }
    );
  }
  const gone = { domainId: { $nin: ids } };
  await Promise.all([
    AiWatchState.deleteMany(gone),
    AiWatchRun.deleteMany(gone),
    AdvisorCandidate.deleteMany(gone),
  ]);
}

function claim(now) {
  return AiWatchState.findOneAndUpdate(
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
 * Weekly AI-assistant watch. Every `intervalMs` it claims due domains one at a time and runs
 * them in sequence (provider rate limits matter more than speed here).
 * @param {{ providers: any[], capUsd: number, intervalDays: number, intervalMs?: number,
 *   now?: () => Date, random?: () => number, runAiWatch?: typeof defaultRun, deps?: object }} opts
 */
function createAiWatchScheduler({
  providers,
  capUsd,
  intervalDays,
  intervalMs = 5 * 60_000,
  now = () => new Date(),
  random = Math.random,
  runAiWatch = defaultRun,
  deps = {},
}) {
  let timer = null;
  let running = null;

  async function tick() {
    if (!providers.length) return 0;
    await syncStates(now());
    let done = 0;
    while (done < MAX_PER_TICK) {
      const at = now();
      const state = await claim(at);
      if (!state) break;
      const domain = await Domain.findById(state.domainId).lean();
      try {
        if (domain) await runAiWatch(domain, { ...deps, providers, capUsd, now: at });
      } catch (err) {
        logger.error({ err, domain: domain?.name }, "ai watch run crashed");
      } finally {
        const next = new Date(at.getTime() + intervalDays * DAY_MS + random() * JITTER_MS);
        await AiWatchState.updateOne(
          { _id: state._id },
          { $set: { runningSince: null, lastRunAt: at, nextRunAt: next } }
        );
      }
      done += 1;
    }
    return done;
  }

  function guardedTick() {
    if (running) return running;
    running = tick()
      .catch((err) => logger.error({ err }, "ai watch tick failed"))
      .finally(() => {
        running = null;
      });
    return running;
  }

  function start() {
    if (timer) return;
    timer = setInterval(guardedTick, intervalMs);
    timer.unref();
    guardedTick();
  }

  async function stop() {
    if (timer) clearInterval(timer);
    timer = null;
    if (running) await running;
  }

  return { start, stop, tick };
}

/** "Run now" from the page: due now, at most once a day. */
async function requestRun(domainId, now = new Date()) {
  const res = await AiWatchState.updateOne(
    {
      domainId,
      runningSince: null,
      $or: [{ lastRunAt: null }, { lastRunAt: { $lte: new Date(now.getTime() - DAY_MS) } }],
    },
    { $set: { nextRunAt: now } }
  );
  return res.matchedCount === 1;
}

module.exports = { createAiWatchScheduler, requestRun, CLAIM_EXPIRY_MS };
