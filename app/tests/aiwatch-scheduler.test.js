require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { createAiWatchScheduler, CLAIM_EXPIRY_MS } = require("../src/services/aiwatch/scheduler");

const NOW = new Date("2026-11-29T12:00:00Z");
const DAY = 86400_000;

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "s@example.com", passwordHash: "x" });
  const a = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const b = await models.Domain.create({ userId: user._id, name: "northwind.com" });
  return { ...models, user, a, b };
}

function make(runs, over = {}) {
  return createAiWatchScheduler({
    providers: [/** @type {any} */ ({ id: "fake" })],
    capUsd: 0.05,
    intervalDays: 7,
    now: () => NOW,
    random: () => 0.5,
    runAiWatch: async (domain) => {
      runs.push(domain.name);
      return { sightings: 0 };
    },
    ...over,
  });
}

test("a tick creates missing states and runs every due domain once", async (t) => {
  const { AiWatchState, a } = await seed(t);
  const runs = [];
  const s = make(runs);
  assert.equal(await s.tick(), 2);
  assert.deepEqual(runs.sort(), ["acme-corp.com", "northwind.com"]);
  const st = await AiWatchState.findOne({ domainId: a._id }).lean();
  assert.equal(st.runningSince, null);
  assert.equal(st.lastRunAt.getTime(), NOW.getTime());
  const days = (st.nextRunAt.getTime() - NOW.getTime()) / DAY;
  assert.ok(days >= 7 && days <= 7.25, `next run in ${days} days`);
  assert.equal(await s.tick(), 0, "nothing due on the next tick");
});

test("a claim older than the expiry is retaken; a fresh one is not", async (t) => {
  const { AiWatchState, a, b, user } = await seed(t);
  await AiWatchState.create({
    userId: user._id,
    domainId: a._id,
    nextRunAt: NOW,
    runningSince: new Date(NOW.getTime() - CLAIM_EXPIRY_MS - 1000),
  });
  await AiWatchState.create({
    userId: user._id,
    domainId: b._id,
    nextRunAt: NOW,
    runningSince: new Date(NOW.getTime() - 60_000),
  });
  const runs = [];
  await make(runs).tick();
  assert.deepEqual(runs, ["acme-corp.com"]);
});

test("a crashing run is still rescheduled", async (t) => {
  const { AiWatchState, a } = await seed(t);
  const s = make([], {
    runAiWatch: async () => {
      throw new Error("boom");
    },
  });
  await s.tick();
  const st = await AiWatchState.findOne({ domainId: a._id }).lean();
  assert.equal(st.runningSince, null);
  assert.ok(st.nextRunAt > NOW);
});

test("rows of a deleted domain are removed on the next tick", async (t) => {
  const { Domain, AiWatchState, AiWatchRun, AdvisorCandidate, a, user } = await seed(t);
  await make([]).tick();
  await AiWatchRun.create({ userId: user._id, domainId: a._id, startedAt: NOW });
  await AdvisorCandidate.create({
    userId: user._id,
    domainId: a._id,
    name: "x-acme.com",
    firstSeenAt: NOW,
    lastSeenAt: NOW,
  });
  await Domain.deleteOne({ _id: a._id });
  await make([]).tick();
  assert.equal(await AiWatchState.countDocuments({ domainId: a._id }), 0);
  assert.equal(await AiWatchRun.countDocuments({ domainId: a._id }), 0);
  assert.equal(await AdvisorCandidate.countDocuments({ domainId: a._id }), 0);
});

test("without providers the scheduler does nothing", async (t) => {
  await seed(t);
  const runs = [];
  assert.equal(await make(runs, { providers: [] }).tick(), 0);
  assert.deepEqual(runs, []);
});
