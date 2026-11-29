require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withBlockingDb, seed } = require("./helpers/blocking");
const svc = require("../src/services/blocking/service");
const jobs = require("../src/services/blocking/jobs");
const { DefenderError } = require("../src/services/blocking/defender");

const T0 = new Date("2026-11-29T12:00:00Z");
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const at = (ms) => new Date(T0.getTime() + ms);
const TENANT = "8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f";

/** Fake Defender client: records calls, hands out ids, can fail on demand. */
function fakeClient() {
  let next = 100;
  const c = {
    submits: [],
    removes: [],
    failWith: null,
    async submit(tenantId, ind) {
      if (c.failWith) throw c.failWith;
      c.submits.push({ tenantId, ...ind });
      next += 1;
      return { id: String(next) };
    },
    async remove(tenantId, id) {
      if (c.failWith) throw c.failWith;
      c.removes.push({ tenantId, id });
      return true;
    },
  };
  return c;
}

async function setup(t, { defender = true, url } = {}) {
  const m = await withBlockingDb(t);
  const s = await seed(m);
  if (defender) {
    await svc.bindTenant(s.user, TENANT, { now: T0 });
    await svc.setDefenderEnabled(s.user, true, { now: T0 });
  }
  const { entry } = await svc.confirmBlock(
    s.user,
    { sightingId: String(s.sighting._id), days: 30, confirmed: true, url },
    { now: T0 }
  );
  return { m, ...s, entry };
}

const actions = async (m, userId) =>
  (await m.BlockAudit.find({ userId }).sort({ at: 1, _id: 1 })).map((a) => a.action);

test("nothing happens during the warning period", async (t) => {
  const { m, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(23 * HOUR), client });
  assert.equal((await m.BlockEntry.findById(entry._id)).status, "pending");
  assert.equal(client.submits.length, 0);
});

test("after the warning period the entry activates and both indicators are pushed", async (t) => {
  const { m, user, entry } = await setup(t, { url: "https://acme-c0rp.com/login" });
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "active");
  assert.equal(e.defender.domainIndicatorId, "101");
  assert.equal(e.defender.urlIndicatorId, "102");
  assert.equal(e.defender.pushedExpiresAt.getTime(), e.expiresAt.getTime());
  assert.deepEqual(
    client.submits.map((s) => [s.tenantId, s.indicatorType, s.indicatorValue]),
    [
      [TENANT, "DomainName", "acme-c0rp.com"],
      [TENANT, "Url", "https://acme-c0rp.com/login"],
    ]
  );
  assert.match(client.submits[0].title, /acme-corp\.com/);
  // a second tick does not push again
  await jobs.runTick({ now: at(26 * HOUR), client });
  assert.equal(client.submits.length, 2);
  assert.deepEqual(await actions(m, user._id), [
    "defender_connect",
    "defender_settings",
    "confirm",
    "activate",
    "defender_push",
  ]);
});

test("a sighting dismissed during the warning period never activates", async (t) => {
  const { m, sighting, entry } = await setup(t);
  await m.Sighting.updateOne({ _id: sighting._id }, { state: "dismissed" });
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "removed");
  assert.equal(e.removedReason, "sighting_closed");
  assert.equal(client.submits.length, 0);
});

test("a host that became a watched domain after activation is closed instead of pushed", async (t) => {
  const { m, user, entry } = await setup(t);
  await jobs.runTick({ now: at(25 * HOUR), client: null });
  await m.Domain.create({ userId: user._id, name: "acme-c0rp.com" });
  const client = fakeClient();
  await jobs.runTick({ now: at(26 * HOUR), client });
  assert.equal(client.submits.length, 0);
  assert.equal((await m.BlockEntry.findById(entry._id)).removedReason, "guard:own_domain");
});

test("a new tenant gets the indicators only after they are withdrawn from the old one", async (t) => {
  const { m, user, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  assert.equal((await m.BlockEntry.findById(entry._id)).defender.tenantId, TENANT);
  const other = "0f0f0f0f-1a2b-4c3d-9e8f-0a1b2c3d4e5f";
  await svc.unbindTenant(user, { now: at(26 * HOUR) });
  await svc.bindTenant(user, other, { now: at(26 * HOUR) });
  await svc.setDefenderEnabled(user, true, { now: at(26 * HOUR) });
  await jobs.runTick({ now: at(27 * HOUR), client });
  assert.deepEqual(client.removes, [{ tenantId: TENANT, id: "101" }]);
  assert.deepEqual(
    client.submits.map((x) => x.tenantId),
    [TENANT, other]
  );
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.defender.tenantId, other);
  assert.equal(e.defender.domainIndicatorId, "102");
});

test("turning pushing off withdraws live indicators; turning it on pushes them again", async (t) => {
  const { m, user, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  await svc.setDefenderEnabled(user, false, { now: at(26 * HOUR) });
  await jobs.runTick({ now: at(26 * HOUR + 60_000), client });
  assert.deepEqual(client.removes, [{ tenantId: TENANT, id: "101" }]);
  let e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "active", "the block stays for the feed");
  assert.equal(e.defender.live, undefined);
  assert.ok((await actions(m, user._id)).includes("defender_withdraw"));
  await svc.setDefenderEnabled(user, true, { now: at(27 * HOUR) });
  await jobs.runTick({ now: at(27 * HOUR + 60_000), client });
  e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.defender.live, true);
  assert.equal(client.submits.length, 2);
});

test("a deleted account's live indicators are deleted, then the tombstone goes", async (t) => {
  const { m, user, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  await svc.releaseAccount(user._id, { now: at(26 * HOUR) });
  assert.equal(await m.BlockEntry.countDocuments(), 1);
  await jobs.runTick({ now: at(26 * HOUR + 60_000), client });
  assert.deepEqual(client.removes, [{ tenantId: TENANT, id: "101" }]);
  assert.equal(await m.BlockEntry.countDocuments({ _id: entry._id }), 0);
  assert.equal(await m.BlockAudit.countDocuments(), 0, "no audit rows for a deleted account");
});

test("a 403 stops the tenant for this tick instead of failing every entry", async (t) => {
  const { m, user, domain } = await setup(t);
  const s2 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-corp.net",
  });
  await svc.confirmBlock(
    user,
    { sightingId: String(s2._id), days: 30, confirmed: true },
    { now: T0 }
  );
  let calls = 0;
  const client = {
    async submit() {
      calls += 1;
      throw new DefenderError("Defender API 403", { code: "forbidden", status: 403 });
    },
    async remove() {},
  };
  await jobs.runTick({ now: at(25 * HOUR), client });
  assert.equal(calls, 1);
});

test("dismissing a sighting lifts an active block on the next tick", async (t) => {
  const { m, sighting, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  await m.Sighting.updateOne({ _id: sighting._id }, { state: "dismissed" });
  await jobs.runTick({ now: at(25 * HOUR + 5 * 60_000), client });
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.removedReason, "sighting_closed");
  assert.deepEqual(client.removes, [{ tenantId: TENANT, id: "101" }]);
});

test("a host that became a watched domain during the warning period never activates", async (t) => {
  const { m, user, entry } = await setup(t);
  await m.Domain.create({ userId: user._id, name: "acme-c0rp.com" });
  await jobs.runTick({ now: at(25 * HOUR), client: fakeClient() });
  assert.equal((await m.BlockEntry.findById(entry._id)).removedReason, "guard:own_domain");
});

test("without Defender the entry still activates (for the feed) and nothing is pushed", async (t) => {
  const { m, entry } = await setup(t, { defender: false });
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  assert.equal((await m.BlockEntry.findById(entry._id)).status, "active");
  assert.equal(client.submits.length, 0);
});

test("a push failure is recorded once and retried after 15 minutes", async (t) => {
  const { m, user, entry } = await setup(t);
  const client = fakeClient();
  client.failWith = new DefenderError("Defender API 403 Forbidden", {
    code: "forbidden",
    status: 403,
  });
  await jobs.runTick({ now: at(25 * HOUR), client });
  let e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.status, "active");
  assert.equal(e.defender.error, "forbidden");
  await jobs.runTick({ now: at(25 * HOUR + 5 * 60_000), client });
  assert.equal((await actions(m, user._id)).filter((a) => a === "defender_error").length, 1);
  client.failWith = null;
  await jobs.runTick({ now: at(25 * HOUR + 10 * 60_000), client });
  assert.equal(client.submits.length, 0, "not yet: 15 minute back-off");
  await jobs.runTick({ now: at(25 * HOUR + 16 * 60_000), client });
  e = await m.BlockEntry.findById(entry._id);
  assert.equal(e.defender.domainIndicatorId, "101");
  assert.equal(e.defender.error, undefined);
  const cfg = await m.BlockConfig.findOne({ userId: user._id });
  assert.equal(cfg.defender.lastError, undefined);
  assert.equal(e.defender.live, true);
});

test("our indicator cap is respected", async (t) => {
  const { m, user, domain, entry } = await setup(t);
  // one indicator already ours in this tenant
  const s2 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-corp.net",
  });
  await svc.confirmBlock(
    user,
    { sightingId: String(s2._id), days: 30, confirmed: true },
    { now: T0 }
  );
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client, maxIndicators: 1 });
  const all = await m.BlockEntry.find({ userId: user._id }).sort({ _id: 1 });
  assert.equal(all.filter((e) => e.defender?.live).length, 1);
  assert.equal(all.filter((e) => e.defender?.error === "cap_reached").length, 1);
  assert.equal(String(all[0]._id), String(entry._id));
});

test("renewing an active, pushed entry re-pushes the new expiry", async (t) => {
  const { m, user, entry } = await setup(t);
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  await svc.renewBlock(user, String(entry._id), 60, { now: at(26 * HOUR) });
  await jobs.runTick({ now: at(27 * HOUR), client });
  assert.equal(client.submits.length, 2);
  const e = await m.BlockEntry.findById(entry._id);
  assert.equal(client.submits[1].expirationTime, e.expiresAt.toISOString());
  assert.equal(e.defender.pushedExpiresAt.getTime(), e.expiresAt.getTime());
});

test("removing an active entry deletes its indicators on the next tick", async (t) => {
  const { m, user, entry } = await setup(t, { url: "https://acme-c0rp.com/login" });
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  await svc.removeBlock(user, String(entry._id), { now: at(26 * HOUR) });
  await jobs.runTick({ now: at(26 * HOUR + 60_000), client });
  assert.deepEqual(client.removes.map((r) => r.id).sort(), ["101", "102"]);
  const e = await m.BlockEntry.findById(entry._id);
  assert.ok(e.defender.deletedAt);
  assert.equal(e.defender.live, undefined);
  await jobs.runTick({ now: at(27 * HOUR), client });
  assert.equal(client.removes.length, 2, "not deleted twice");
});

test("nightly cleanup expires entries, removes closed sightings and guarded hosts, and deletes indicators", async (t) => {
  const { m, user, domain, sighting, entry } = await setup(t);
  const s2 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-corp.net",
  });
  const s3 = await m.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acmecorp.io",
  });
  const e2 = (
    await svc.confirmBlock(
      user,
      { sightingId: String(s2._id), days: 1, confirmed: true },
      { now: T0 }
    )
  ).entry;
  const e3 = (
    await svc.confirmBlock(
      user,
      { sightingId: String(s3._id), days: 30, confirmed: true },
      { now: T0 }
    )
  ).entry;
  const client = fakeClient();
  await jobs.runTick({ now: at(25 * HOUR), client });
  assert.equal(client.submits.length, 3);

  await m.Sighting.updateOne({ _id: sighting._id }, { state: "ignored" });
  await m.BlockConfig.updateOne({ userId: user._id }, { $set: { partners: ["acmecorp.io"] } });
  const r = await jobs.runCleanup({ now: at(3 * DAY), client });
  assert.deepEqual(r, { expired: 1, closed: 1, guarded: 1, deleted: 3 });
  const reasons = Object.fromEntries(
    (await m.BlockEntry.find({ userId: user._id })).map((e) => [String(e._id), e.removedReason])
  );
  assert.equal(reasons[String(entry._id)], "sighting_closed");
  assert.equal(reasons[String(e2._id)], "expired");
  assert.equal(reasons[String(e3._id)], "guard:partner_domain");
  assert.equal(client.removes.length, 3);
  const a = await actions(m, user._id);
  assert.ok(a.includes("expire") && a.includes("sighting_closed") && a.includes("guard_remove"));
});

test("a deleted sighting counts as closed", async (t) => {
  const { m, sighting, entry } = await setup(t);
  await jobs.runTick({ now: at(25 * HOUR), client: fakeClient() });
  await m.Sighting.deleteOne({ _id: sighting._id });
  await jobs.runCleanup({ now: at(2 * DAY), client: fakeClient() });
  assert.equal((await m.BlockEntry.findById(entry._id)).removedReason, "sighting_closed");
});

test("the scheduler runs cleanup at start and once per UTC day after 03:00", async () => {
  const calls = [];
  let now = new Date("2026-11-29T12:00:00Z");
  const sched = jobs.createBlockScheduler({
    now: () => now,
    client: fakeClient(),
    tick: async () => calls.push("tick"),
    cleanup: async () => calls.push("cleanup"),
  });
  await sched.step();
  assert.deepEqual(calls, ["cleanup", "tick"]);
  await sched.step();
  assert.deepEqual(calls.slice(2), ["tick"]);
  now = new Date("2026-11-30T02:59:00Z");
  await sched.step();
  assert.deepEqual(calls.slice(3), ["tick"]);
  now = new Date("2026-11-30T03:01:00Z");
  await sched.step();
  assert.deepEqual(calls.slice(4), ["cleanup", "tick"]);
  await sched.stop();
});
