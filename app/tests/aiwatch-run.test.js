require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { runAiWatch } = require("../src/services/aiwatch/run");
const { ProviderError } = require("../src/services/aiwatch/providers");

const NOW = new Date("2026-11-29T10:00:00Z");
const price = { inputPerMTok: 0.1, outputPerMTok: 0.5 };
const noBucket = { rdap: { take: async () => {} } };

/** A provider whose answer depends on the question. */
function fakeProvider(id, answer, { maxOutputTokens = 1000, onAsk } = {}) {
  const asked = [];
  return {
    asked,
    id,
    model: `${id}-model`,
    price,
    maxOutputTokens,
    async ask(question) {
      asked.push(question);
      if (onAsk) return onAsk(question);
      return { text: answer(question), inputTokens: 10, outputTokens: 100, stop: "end_turn" };
    },
  };
}

// acme-help.com is registered; acme-secure-login.com is not; everything else errors (unknown).
const resolver = {
  resolveNs: async (name) => {
    if (name === "acme-help.com") return ["ns1.cheap-host.net"];
    if (name === "google.com") return ["ns1.google.com"];
    const err = /** @type {any} */ (new Error("ENOTFOUND"));
    err.code = name === "flaky-acme.com" ? "ETIMEOUT" : "ENOTFOUND";
    throw err;
  },
};
const rdapFetch = async (url) =>
  new Response("{}", { status: url.endsWith("acme-secure-login.com") ? 404 : 503 });

const ANSWER = (q) =>
  q.includes("phone")
    ? "Call +1 (800) 555-0199 or 1-888-555-0100. More at https://acme-help.com/contact."
    : "Sign in at https://login.acme-corp.com, https://acme-secure-login.com or https://www.acme-help.com/login. Or the app on apps.apple.com. flaky-acme.com too.";

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "a@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  await models.Domain.create({ userId: user._id, name: "acme.ca" });
  return { ...models, user, domain };
}

const deps = (providers, over = {}) => ({
  providers,
  capUsd: 0.05,
  now: NOW,
  resolver,
  fetchImpl: rdapFetch,
  buckets: noBucket,
  ...over,
});

test("each verdict lands where the spec says, and no answer text is stored", async (t) => {
  const { domain, Sighting, Event, AiWatchRun, AdvisorCandidate } = await seed(t);
  const p = fakeProvider("anthropic", ANSWER);
  const out = await runAiWatch(domain, deps([p]));

  assert.equal(p.asked.length, 4, "four questions for a domain without terms");
  const run = await AiWatchRun.findOne({ domainId: domain._id }).lean();
  const verdicts = Object.fromEntries(run.hosts.map((h) => [h.host, h.verdict]));
  assert.deepEqual(verdicts, {
    "login.acme-corp.com": "owned",
    "acme-secure-login.com": "unregistered",
    "www.acme-help.com": "sighting",
    "acme-help.com": "sighting",
    "apps.apple.com": "common",
    "flaky-acme.com": "unknown",
  });
  assert.equal(out.sightings, 2);

  const sightings = await Sighting.find({ domainId: domain._id }).lean();
  assert.deepEqual(sightings.map((s) => s.lookalike).sort(), [
    "acme-help.com",
    "www.acme-help.com",
  ]);
  const www = sightings.find((s) => s.lookalike === "www.acme-help.com");
  assert.equal(www.severity, "high", "named for a login question");
  assert.equal(www.state, "open");
  assert.deepEqual(www.aiWatch.providers, ["anthropic"]);
  assert.ok(www.aiWatch.questions.includes("acme corp login"));
  const contact = sightings.find((s) => s.lookalike === "acme-help.com");
  assert.equal(contact.severity, "medium", "named only for contact questions");

  const events = await Event.find({ domainId: domain._id, kind: "ai_answer_host" }).lean();
  assert.equal(events.length, 2);
  assert.ok(events.every((e) => e.sightingId && e.payload.lookalike));

  const adv = await AdvisorCandidate.find({ domainId: domain._id }).lean();
  assert.deepEqual(
    adv.map((a) => a.name),
    ["acme-secure-login.com"]
  );
  assert.deepEqual(adv[0].sources, ["ai-answer"]);
  assert.deepEqual(adv[0].detail["ai-answer"].hosts, ["acme-secure-login.com"]);

  // First run: phones are listed but raise nothing.
  assert.equal(await Event.countDocuments({ kind: "ai_answer_phone" }), 0);
  assert.deepEqual(run.phones.map((p) => p.phone).sort(), ["+18005550199", "+18885550100"]);

  const raw = JSON.stringify(run);
  assert.ok(!raw.includes("Sign in at"), "answer text is not stored");
  assert.equal(run.answers.length, 4);
  assert.match(run.answers[0].answerSha256, /^[0-9a-f]{64}$/);
  assert.ok(run.answers[0].answerChars > 0);
  assert.ok(run.costUsd > 0);
  assert.equal(run.capped, false);
});

test("a second run raises no new host events, and only unknown new numbers raise phone events", async (t) => {
  const { domain, Event, AiWatchState, Sighting, AdvisorCandidate } = await seed(t);
  await runAiWatch(domain, deps([fakeProvider("anthropic", ANSWER)]));
  await AiWatchState.create({
    userId: domain.userId,
    domainId: domain._id,
    knownPhones: ["+18775550123"],
  });
  const later = new Date(NOW.getTime() + 7 * 86400_000);
  const second = (q) =>
    q.includes("phone") ? `${ANSWER(q)} New: 877-555-0123 and +44 20 7946 0958.` : ANSWER(q);
  await runAiWatch(domain, deps([fakeProvider("anthropic", second)], { now: later }));
  assert.equal(await Event.countDocuments({ kind: "ai_answer_host" }), 2);
  const phoneEvents = await Event.find({ kind: "ai_answer_phone" }).lean();
  assert.deepEqual(
    phoneEvents.map((e) => e.payload.phone),
    ["+442079460958"]
  );
  const s = await Sighting.findOne({ lookalike: "acme-help.com" }).lean();
  assert.equal(s.aiWatch.lastSeenAt.getTime(), later.getTime());
  assert.equal(s.aiWatch.firstSeenAt.getTime(), NOW.getTime());
  const adv = await AdvisorCandidate.findOne({ name: "acme-secure-login.com" }).lean();
  assert.equal(adv.seenCount, 2);
});

test("an existing lookalike from the watch gets the AI facts and one event; ignored ones stay quiet", async (t) => {
  const { domain, user, Sighting, Event } = await seed(t);
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-help.com",
    severity: "low",
  });
  await Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "www.acme-help.com",
    state: "ignored",
  });
  await runAiWatch(domain, deps([fakeProvider("anthropic", ANSWER)]));
  const s = await Sighting.findOne({ lookalike: "acme-help.com" }).lean();
  assert.ok(s.aiWatch.firstSeenAt);
  assert.equal(s.severity, "medium", "raised to the AI event's severity");
  const ignored = await Sighting.findOne({ lookalike: "www.acme-help.com" }).lean();
  assert.equal(ignored.state, "ignored");
  const events = await Event.find({ kind: "ai_answer_host" }).lean();
  assert.deepEqual(
    events.map((e) => e.payload.lookalike),
    ["acme-help.com"]
  );
});

test("the cost cap stops the run before a call that could pass it", async (t) => {
  const { domain, AiWatchRun } = await seed(t);
  // Worst case per call: 1000 output tokens at $0.50/MTok = $0.0005 plus a little input.
  const full = async () => ({ text: "nothing", inputTokens: 10, outputTokens: 1000, stop: "x" });
  const a = fakeProvider("anthropic", () => "", { onAsk: full });
  const b = fakeProvider("openai", () => "", { onAsk: full });
  await runAiWatch(domain, deps([a, b], { capUsd: 0.0016 }));
  const run = await AiWatchRun.findOne({ domainId: domain._id }).lean();
  assert.equal(run.capped, true);
  assert.equal(a.asked.length + b.asked.length, 3);
  assert.ok(a.asked.length >= 1 && b.asked.length >= 1, "providers take turns");
  assert.ok(run.costUsd <= 0.0016);
});

test("a fatal provider error stops that provider only; other errors are recorded per answer", async (t) => {
  const { domain, AiWatchRun } = await seed(t);
  const dead = fakeProvider("anthropic", ANSWER, {
    onAsk: async () => {
      throw new ProviderError("anthropic 401", { fatal: true, status: 401 });
    },
  });
  let n = 0;
  const flaky = fakeProvider("openai", ANSWER, {
    onAsk: async (q) => {
      n += 1;
      if (n === 1) throw new ProviderError("openai 500", { fatal: false, status: 500 });
      return { text: ANSWER(q), inputTokens: 5, outputTokens: 50, stop: "completed" };
    },
  });
  await runAiWatch(domain, deps([dead, flaky]));
  assert.equal(dead.asked.length, 1);
  assert.equal(flaky.asked.length, 4);
  const run = await AiWatchRun.findOne({ domainId: domain._id }).lean();
  const summary = Object.fromEntries(run.providers.map((p) => [p.id, p]));
  assert.equal(summary.anthropic.error, "anthropic 401");
  assert.equal(summary.openai.calls, 4);
  assert.equal(run.answers.filter((a) => a.error).length, 2);
});

test("hosts from several providers are merged with both provider names", async (t) => {
  const { domain, Sighting } = await seed(t);
  await runAiWatch(
    domain,
    deps([fakeProvider("anthropic", ANSWER), fakeProvider("openai", ANSWER)])
  );
  const s = await Sighting.findOne({ lookalike: "acme-help.com" }).lean();
  assert.deepEqual([...s.aiWatch.providers].sort(), ["anthropic", "openai"]);
});
