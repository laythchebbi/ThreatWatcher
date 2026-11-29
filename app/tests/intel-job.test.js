require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");

const box = require("../src/services/intel/secret-box");
const feeds = require("../src/services/intel/feeds");
const { createIntelJob } = require("../src/services/intel/job");

const sentinel = (on) => ({
  tenantId: "11111111-2222-4333-8444-555555555555",
  clientId: "66666666-7777-4888-9999-000000000000",
  secretSealed: box.seal("s"),
  workspaceId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
  ingestEndpoint: "https://tw-a1.eastus-1.ingest.monitor.azure.com",
  dcrImmutableId: "dcr-0123456789abcdef0123456789abcdef",
  streamName: "Custom-ThreatWatcherEvents",
  eventsEnabled: on,
  indicatorsEnabled: on,
});

test("a tick syncs and pushes enabled feeds only, one run at a time", async (t) => {
  const models = await withDb(t);
  const make = async (email, on) => {
    const u = await models.User.create({ email, passwordHash: "x" });
    const d = await models.Domain.create({ userId: u._id, name: `${email.split("@")[0]}.com` });
    await models.Sighting.create({
      userId: u._id,
      domainId: d._id,
      lookalike: `x${email.split("@")[0]}.com`,
      severity: "high",
    });
    await models.Event.create({
      userId: u._id,
      domainId: d._id,
      kind: "new_lookalike",
      severity: "high",
      at: new Date(),
    });
    const feed = await feeds.getOrCreate(u._id);
    await models.IntelFeed.updateOne({ _id: feed._id }, { $set: { sentinel: sentinel(on) } });
    return feed;
  };
  const on = await make("on@example.com", true);
  const off = await make("off@example.com", false);

  const urls = [];
  const fetch = async (url) => {
    urls.push(String(url));
    return new Response(null, { status: url.includes("api.ti.sentinel") ? 200 : 204 });
  };
  const job = createIntelJob({ fetch, getToken: async () => "t" });
  const [a, b] = await Promise.all([job.tick(), job.tick()]);
  assert.equal(b.skipped, true, "second overlapping tick is skipped");
  assert.equal(a.feeds, 1);
  assert.equal(urls.filter((u) => u.includes("ingest.monitor.azure.com")).length, 1);
  assert.equal(urls.filter((u) => u.includes("api.ti.sentinel.azure.com")).length, 1);
  assert.ok((await models.IntelFeed.findById(on._id)).syncedAt);
  assert.equal((await models.IntelFeed.findById(off._id)).syncedAt, null);
  job.start();
  await job.stop();
});

test("one feed's failure does not stop the next", async (t) => {
  const models = await withDb(t);
  for (const email of ["a@example.com", "b@example.com"]) {
    const u = await models.User.create({ email, passwordHash: "x" });
    const feed = await feeds.getOrCreate(u._id);
    await models.IntelFeed.updateOne({ _id: feed._id }, { $set: { sentinel: sentinel(true) } });
  }
  let calls = 0;
  const job = createIntelJob({
    fetch: async () => new Response(null, { status: 200 }),
    getToken: async () => {
      calls += 1;
      if (calls === 1) throw new Error("boom");
      return "t";
    },
  });
  const r = await job.tick();
  assert.equal(r.feeds, 2);
});
