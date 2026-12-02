require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const CodeWatch = require("../src/models/codeWatch");
const CodeSighting = require("../src/models/codeSighting");
const { runCodeWatch, termsFor } = require("../src/services/codewatch/run");
const { claimWatch, createCodeWatchScheduler } = require("../src/services/codewatch/scheduler");

const NOW = new Date("2026-11-29T12:00:00Z");
const DAY = 24 * 3600_000;

/** Stub sources: a table of results per platform, recording every query. */
function stubSources(table) {
  const queries = [];
  const sources = {};
  for (const platform of ["github", "gitlab", "npm", "nuget"]) {
    sources[platform] = async (q) => {
      queries.push(`${platform}:${q}`);
      const v = table[platform];
      if (v instanceof Error) throw v;
      return v || [];
    };
  }
  const probed = [];
  const probe = async (names) => {
    probed.push(...names);
    return table.pypi || [];
  };
  return { sources, probe, queries, probed };
}

const pkg = (platform, name, extra = {}) => ({
  platform,
  assetType: "package",
  name,
  url: `https://example.invalid/${name}`,
  ...extra,
});

async function seed(t, watch = {}) {
  const models = await withDb(t);
  await Promise.all([CodeWatch.syncIndexes(), CodeSighting.syncIndexes()]);
  const user = await models.User.create({ email: "c@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    target: 1,
    terms: ["acme widgets"],
  });
  const w = await CodeWatch.create({ userId: user._id, enabled: true, nextRunAt: NOW, ...watch });
  return { ...models, user, domain, watch: w };
}

test("terms come from each domain's label and brand terms, compacted and capped", () => {
  const id = "d1";
  const terms = termsFor([{ _id: id, name: "acme-corp.com", terms: ["acme widgets", "ab"] }]);
  assert.deepEqual(
    terms.map((t) => t.term),
    ["acmecorp", "acmewidgets"]
  );
  assert.equal(terms[0].domainId, id);
});

test("first run is a baseline: sightings and flagged events, next run in 24 h", async (t) => {
  const { watch, Event, domain } = await seed(t);
  const s = stubSources({
    npm: [pkg("npm", "acmecorp-login", { owner: "mallory" })],
    github: [
      { platform: "github", assetType: "org", name: "acme-corp", owner: "acme-corp", url: "u" },
    ],
  });
  const res = await runCodeWatch(watch, { ...s, now: NOW });
  assert.equal(res.matches, 2);
  const rows = await CodeSighting.find().sort({ platform: 1 }).lean();
  assert.deepEqual(
    rows.map((r) => [r.platform, r.name, r.match.kind, r.severity, r.baseline]),
    [
      ["github", "acme-corp", "exact", "medium", true],
      ["npm", "acmecorp-login", "contains", "medium", true],
    ]
  );
  assert.equal(String(rows[0].domainId), String(domain._id));
  const events = await Event.find().lean();
  assert.equal(events.length, 2);
  assert.ok(events.every((e) => e.kind === "code_lookalike" && e.payload.baseline === true));
  assert.ok(events.every((e) => e.payload.codeSightingId && e.payload.name));
  const w = await CodeWatch.findById(watch._id).lean();
  assert.equal(+w.nextRunAt, +NOW + DAY);
  assert.equal(+w.lastRunAt, +NOW);
  assert.equal(+w.baselineDoneAt, +NOW);
  assert.equal(w.runningSince, null);
  assert.ok(s.queries.includes("npm:acmecorp") && s.queries.includes("github:acmewidgets"));
  assert.ok(s.probed.includes("acmecorp-sdk"));
});

test("later runs: known rows stay quiet, new rows raise an event without the baseline flag", async (t) => {
  const { watch, Event } = await seed(t, { baselineDoneAt: new Date(+NOW - DAY) });
  await CodeSighting.create({
    userId: watch.userId,
    platform: "npm",
    name: "acmecorp-login",
    key: "acmecorp-login",
    severity: "medium",
    firstSeenAt: new Date(+NOW - 5 * DAY),
  });
  const s = stubSources({
    npm: [pkg("npm", "acmecorp-login"), pkg("npm", "acmecorp-colors")],
  });
  await runCodeWatch(watch, { ...s, now: NOW });
  const events = await Event.find().lean();
  assert.equal(events.length, 1);
  assert.equal(events[0].payload.name, "acmecorp-colors");
  assert.equal(events[0].payload.baseline, undefined);
  const known = await CodeSighting.findOne({ key: "acmecorp-login" }).lean();
  assert.equal(+known.lastSeenAt, +NOW);
  assert.equal(+known.firstSeenAt, +NOW - 5 * DAY);
});

test("a dismissed row reopens only when its severity rises", async (t) => {
  const { watch, Event } = await seed(t, { baselineDoneAt: new Date(+NOW - DAY) });
  const base = { userId: watch.userId, platform: "npm", state: "dismissed" };
  await CodeSighting.create([
    { ...base, name: "acmecorp-colors", key: "acmecorp-colors", dismissedAtSeverity: "low" },
    { ...base, name: "acmecorp-login", key: "acmecorp-login", dismissedAtSeverity: "medium" },
  ]);
  const fresh = new Date(+NOW - 2 * DAY).toISOString();
  const s = stubSources({
    npm: [
      pkg("npm", "acmecorp-colors", { sourceCreatedAt: fresh }), // low → medium (new)
      pkg("npm", "acmecorp-login"), // medium, as dismissed
    ],
  });
  await runCodeWatch(watch, { ...s, now: NOW });
  const rows = Object.fromEntries((await CodeSighting.find().lean()).map((r) => [r.name, r]));
  assert.equal(rows["acmecorp-colors"].state, "open");
  assert.equal(rows["acmecorp-login"].state, "dismissed");
  const events = await Event.find().lean();
  assert.deepEqual(
    events.map((e) => [e.payload.name, e.payload.reopened]),
    [["acmecorp-colors", true]]
  );
});

test("ignored rows and owned accounts raise nothing", async (t) => {
  const { watch, Event } = await seed(t, {
    ownAccounts: [{ platform: "npm", name: "acme" }],
  });
  await CodeSighting.create({
    userId: watch.userId,
    platform: "npm",
    name: "acmecorp-colors",
    key: "acmecorp-colors",
    state: "ignored",
  });
  const s = stubSources({
    npm: [pkg("npm", "acmecorp-colors"), pkg("npm", "acmecorp-login", { owners: ["acme"] })],
  });
  await runCodeWatch(watch, { ...s, now: NOW });
  assert.equal(await Event.countDocuments(), 0);
  assert.equal(await CodeSighting.countDocuments(), 1);
});

test("own packages: searched by name and matched at high severity", async (t) => {
  const { watch } = await seed(t, { ownPackages: [{ ecosystem: "npm", name: "@acme/sdk" }] });
  const s = stubSources({ npm: [pkg("npm", "@acme/sdk"), pkg("npm", "acme-sdk")] });
  await runCodeWatch(watch, { ...s, now: NOW });
  assert.ok(s.queries.includes("npm:@acme/sdk"));
  assert.ok(!s.queries.includes("github:@acme/sdk"), "code hosts get brand terms only");
  const rows = await CodeSighting.find().lean();
  assert.deepEqual(
    rows.map((r) => [r.name, r.match.kind, r.match.ownPackage, r.severity]),
    [["acme-sdk", "own_confusable", "@acme/sdk", "high"]]
  );
});

test("a failing source is recorded and the others still produce", async (t) => {
  const { watch } = await seed(t);
  const s = stubSources({
    gitlab: new Error("gitlab 429"),
    npm: [pkg("npm", "acmecorp-login")],
  });
  await runCodeWatch(watch, { ...s, now: NOW });
  const w = await CodeWatch.findById(watch._id).lean();
  assert.deepEqual(w.lastErrors, [{ source: "gitlab", message: "gitlab 429" }]);
  assert.equal(await CodeSighting.countDocuments(), 1);
  assert.equal(s.queries.filter((q) => q.startsWith("gitlab:")).length, 1, "stops after a failure");
});

test("no domains: nothing runs, and the watch says why", async (t) => {
  const { watch, Domain } = await seed(t);
  await Domain.deleteMany({});
  const s = stubSources({ npm: [pkg("npm", "acmecorp-login")] });
  const res = await runCodeWatch(watch, { ...s, now: NOW });
  assert.equal(res.skipped, "no_domains");
  assert.equal(s.queries.length, 0);
  const w = await CodeWatch.findById(watch._id).lean();
  assert.equal(w.lastErrors[0].source, "setup");
  assert.equal(+w.nextRunAt, +NOW + DAY);
});

test("scheduler claims only enabled, due, unclaimed watches", async (t) => {
  const { watch, user } = await seed(t);
  const other = await CodeWatch.create({
    userId: (
      await require("../src/models/user").create({ email: "o@example.com", passwordHash: "x" })
    )._id,
    enabled: false,
    nextRunAt: NOW,
  });
  const claimed = await claimWatch(NOW);
  assert.equal(String(claimed._id), String(watch._id));
  assert.equal(await claimWatch(NOW), null, "already claimed, the other is off");
  // A claim older than 30 minutes is abandoned and can be retaken.
  assert.ok(await claimWatch(new Date(+NOW + 31 * 60_000)));
  assert.ok(user && other);
});

test("scheduler tick runs a claimed watch once", async (t) => {
  const { watch } = await seed(t);
  const ran = [];
  const sched = createCodeWatchScheduler({
    run: async (w) => void ran.push(String(w._id)),
    now: () => NOW,
  });
  assert.equal(await sched.tick(), 1);
  assert.equal(await sched.tick(), 0);
  assert.deepEqual(ran, [String(watch._id)]);
  await sched.stop();
});
