require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { createTakedownTicker } = require("../src/services/takedown/ticker");
const cases = require("../src/services/takedown/cases");

const H = 3600_000;
const T0 = new Date("2026-11-01T00:00:00Z");

test("one tick prepares due follow-ups and runs the recurrence watch", async (t) => {
  const { User, Domain, Sighting, TakedownCase } = await withDb(t);
  const user = await User.create({ email: "p@example.com", passwordHash: "x" });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  const mk = (lookalike) =>
    Sighting.create({
      userId: user._id,
      domainId: domain._id,
      lookalike,
      lastSeenAt: T0,
      dns: { resolves: true, a: ["203.0.113.7"], ns: [] },
    });
  const ctx = { user, settings: null };
  const a = await cases.openCase({
    user,
    domain,
    sighting: await mk("acme-c0rp.com"),
    ctx,
    ladder: ["netbeacon", "apwg"],
    followUpHours: 2,
    now: T0,
  });
  await cases.confirmReport(a, a.reports[0]._id, { ctx, now: T0 });
  const b = await cases.openCase({
    user,
    domain,
    sighting: await mk("acme-corp.net"),
    ctx,
    ladder: ["apwg"],
    now: T0,
  });
  await cases.confirmReport(b, b.reports[0]._id, { ctx, now: T0 });
  await cases.markRemoved(b, { now: T0, sighting: { dns: { resolves: true }, http: {} } });

  let clock = new Date(T0.getTime() + 3 * H);
  const ticker = createTakedownTicker({ now: () => clock });
  assert.deepEqual(await ticker.tick(), { followUps: 1, recurrence: 0 });
  assert.equal((await TakedownCase.findById(a._id)).reports[1].channel, "apwg");

  clock = new Date(T0.getTime() + 91 * 24 * H);
  const out = await ticker.tick();
  assert.equal(out.recurrence, 1);
  assert.equal((await TakedownCase.findById(b._id)).state, "closed");
  await ticker.stop();
});
