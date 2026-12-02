require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runCycle } = require("../src/services/watch/cycle");

const NOW = new Date("2026-11-29T00:00:00Z");

test("the watch cycle resolves sightings that came from AI answers", async (t) => {
  const { User, Domain, Sighting, Event } = await withDb(t);
  const user = await User.create({ email: "c@example.com", passwordHash: "x" });
  const domain = await Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: new Date(NOW.getTime() - 86400_000),
    lastPermutation: ["acme-c0rp.com"],
  });
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "login.acme-help.com",
    severity: "high",
    aiWatch: { firstSeenAt: NOW, lastSeenAt: NOW, providers: ["anthropic"], questions: ["q"] },
  });
  const resolver = {
    resolve4: async (name) => {
      if (name === "login.acme-help.com") return ["203.0.113.7"];
      throw new Error("ENOTFOUND");
    },
    resolveMx: async () => [],
    resolveNs: async () => [],
  };
  await runCycle(domain, {
    worker: { permute: async () => ["acme-c0rp.com"] },
    resolver,
    fetchImpl: async () => {
      throw new Error("no network in tests");
    },
    lists: { parkingNs: new Set(), cdnCidrs: [] },
    now: NOW,
    random: () => Buffer.alloc(32, 1),
  });
  const s = await Sighting.findOne({ lookalike: "login.acme-help.com" }).lean();
  assert.equal(s.dns.resolves, true);
  assert.deepEqual(s.dns.a, ["203.0.113.7"]);
  assert.equal(s.severity, "high", "the AI severity is kept");
  assert.deepEqual(s.aiWatch.providers, ["anthropic"], "AI facts survive the cycle's write");
  assert.ok(await Event.exists({ sightingId: s._id, kind: "dns_live" }));
});
