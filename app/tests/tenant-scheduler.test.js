require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { createTenantScheduler } = require("../src/services/tenant/scheduler");

const T1 = "11111111-1111-1111-1111-111111111111";
const T2 = "22222222-2222-2222-2222-222222222222";

test("a tick runs only the links that are due, one at a time", async (t) => {
  const m = await withDb(t);
  const a = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const now = new Date("2026-11-29T12:00:00Z");
  await m.TenantLink.create({
    userId: a._id,
    tenantId: T1,
    nextCheckAt: new Date("2026-11-29T11:00:00Z"),
  });
  await m.TenantLink.create({
    userId: b._id,
    tenantId: T2,
    nextCheckAt: new Date("2026-11-29T13:00:00Z"),
  });
  const ran = [];
  const s = createTenantScheduler({
    run: async (link, deps) => {
      ran.push([link.tenantId, deps.graph.tag, deps.now.toISOString()]);
    },
    graphFor: (link) => ({ tag: `g-${link.tenantId.slice(0, 1)}` }),
    now: () => now,
  });
  await s.tick();
  assert.deepEqual(ran, [[T1, "g-1", now.toISOString()]]);
});

test("a run that throws pushes that link back an hour and the tick goes on", async (t) => {
  const m = await withDb(t);
  const a = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  const b = await m.User.create({ email: "b@example.com", passwordHash: "x" });
  const now = new Date("2026-11-29T12:00:00Z");
  const due = new Date("2026-11-29T11:00:00Z");
  await m.TenantLink.create({ userId: a._id, tenantId: T1, nextCheckAt: due });
  await m.TenantLink.create({ userId: b._id, tenantId: T2, nextCheckAt: due });
  const ran = [];
  const s = createTenantScheduler({
    run: async (link) => {
      ran.push(link.tenantId);
      if (link.tenantId === T1) throw new Error("boom");
    },
    graphFor: () => ({}),
    now: () => now,
  });
  await s.tick();
  assert.deepEqual(ran.sort(), [T1, T2]);
  const l1 = await m.TenantLink.findOne({ tenantId: T1 }).lean();
  assert.equal(l1.nextCheckAt.toISOString(), "2026-11-29T13:00:00.000Z");
  assert.match(l1.lastError, /boom/);
});

test("ticks do not overlap and stop() waits for the running one", async (t) => {
  const m = await withDb(t);
  const a = await m.User.create({ email: "a@example.com", passwordHash: "x" });
  await m.TenantLink.create({ userId: a._id, tenantId: T1, nextCheckAt: new Date(0) });
  let release;
  let calls = 0;
  const s = createTenantScheduler({
    run: () => {
      calls += 1;
      return new Promise((r) => (release = r));
    },
    graphFor: () => ({}),
    now: () => new Date(),
  });
  const first = s.tick();
  await new Promise((r) => setTimeout(r, 50));
  await s.tick();
  assert.equal(calls, 1);
  const stopped = s.stop();
  release();
  await first;
  await stopped;
});
