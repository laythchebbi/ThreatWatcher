require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { writeMentions } = require("../src/services/watch/mention-writer");

const now = new Date("2026-11-30T00:00:00Z");

/** @param {string} excerpt @param {Partial<Record<string, any>>} [extra] */
const cand = (excerpt, extra = {}) => ({
  source: "telegram",
  sourceRef: "https://t.me/leaks/42",
  excerpt,
  matchedTerms: ["acme-corp"],
  severity: "medium",
  ...extra,
});

async function seed(t) {
  const models = await withDb(t);
  const user = await models.User.create({ email: "w@example.com", passwordHash: "x" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: now,
  });
  return { ...models, user, domain };
}

test("a new candidate gives one mention and one event tied to it", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const link = "https://t.me/leaks/42";
  const res = await writeMentions(domain, [cand("acme corp combo", { link })], {
    models: { Mention, Event },
    now,
  });
  assert.deepEqual(res, { mentions: 1, events: 1 });
  const m = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m.source, "telegram");
  assert.equal(m.state, "open");
  assert.equal(m.link, link);
  assert.equal(String(m.userId), String(domain.userId));
  assert.equal(m.firstSeenAt.getTime(), now.getTime());
  const events = await Event.find({ domainId: domain._id }).lean();
  assert.equal(events.length, 1);
  assert.equal(events[0].kind, "leak_mention");
  assert.equal(events[0].severity, "medium");
  assert.equal(String(events[0].mentionId), String(m._id));
  assert.equal(events[0].at.getTime(), now.getTime());
  assert.deepEqual(events[0].payload, {
    source: "telegram",
    sourceRef: "https://t.me/leaks/42",
    matchedTerms: ["acme-corp"],
    excerpt: "acme corp combo",
  });
});

test("the same candidate again is silent", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const models = { Mention, Event };
  await writeMentions(domain, [cand("acme corp combo")], { models, now });
  const later = new Date(now.getTime() + 60_000);
  const again = await writeMentions(domain, [cand("acme corp combo")], { models, now: later });
  assert.deepEqual(again, { mentions: 0, events: 0 });
  assert.equal(await Mention.countDocuments({ domainId: domain._id }), 1);
  assert.equal(await Event.countDocuments({ domainId: domain._id }), 1);
});

test("a changed excerpt re-opens a dismissed mention, gives one event, keeps the higher severity", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const models = { Mention, Event };
  await writeMentions(domain, [cand("acme corp combo", { severity: "critical" })], {
    models,
    now,
  });
  await Mention.updateOne(
    { domainId: domain._id },
    { $set: { state: "dismissed", dismissedAtSeverity: "critical" } }
  );
  const later = new Date(now.getTime() + 60_000);
  const res = await writeMentions(domain, [cand("acme corp combo, part two")], {
    models,
    now: later,
  });
  assert.deepEqual(res, { mentions: 1, events: 1 });
  const m = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m.state, "open");
  assert.equal(m.excerpt, "acme corp combo, part two");
  assert.equal(m.severity, "critical", "never lowered");
  assert.equal(m.firstSeenAt.getTime(), now.getTime(), "first sighting kept");
  assert.equal(m.lastSeenAt.getTime(), later.getTime());
  const events = await Event.find({ domainId: domain._id }).sort({ at: 1 }).lean();
  assert.equal(events.length, 2);
  assert.equal(String(events[1].mentionId), String(m._id));
  assert.equal(events[1].severity, "medium", "the event carries the candidate's severity");
});

test("baseline puts baseline: true in the payload", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  await writeMentions(domain, [cand("acme corp combo")], {
    models: { Mention, Event },
    now,
    baseline: true,
  });
  const e = await Event.findOne({ domainId: domain._id }).lean();
  assert.equal(e.payload.baseline, true);
});

test("an unchanged candidate does not stop the next one", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const models = { Mention, Event };
  await writeMentions(domain, [cand("acme corp combo")], { models, now });
  const res = await writeMentions(
    domain,
    [cand("acme corp combo"), cand("acme corp vpn", { sourceRef: "https://t.me/leaks/43" })],
    { models, now }
  );
  assert.deepEqual(res, { mentions: 1, events: 1 });
  assert.equal(await Mention.countDocuments({ domainId: domain._id }), 2);
});

test("two writers with the same new candidate give exactly one mention and one event", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const models = { Mention, Event };
  const results = await Promise.all([
    writeMentions(domain, [cand("acme corp combo")], { models, now }),
    writeMentions(domain, [cand("acme corp combo")], { models, now }),
  ]);
  assert.equal(results[0].events + results[1].events, 1);
  assert.equal(await Mention.countDocuments({ domainId: domain._id }), 1);
  assert.equal(await Event.countDocuments({ domainId: domain._id }), 1);
});

test("two changes to one ref in one batch keep the higher severity", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const res = await writeMentions(
    domain,
    [cand("first", { severity: "critical" }), cand("second", { severity: "medium" })],
    { models: { Mention, Event }, now }
  );
  assert.deepEqual(res, { mentions: 2, events: 2 });
  const m = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m.excerpt, "second");
  assert.equal(m.severity, "critical");
});

test("a writer whose write lands after another's higher severity does not lower it", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  await writeMentions(domain, [cand("e1")], { models: { Mention, Event }, now });
  // Y is held right before its write; X writes critical meanwhile; then Y writes medium.
  /** @type {() => void} */
  let release = () => {};
  const gate = new Promise((r) => (release = () => r(undefined)));
  let reachedWrite = () => {};
  const atWrite = new Promise((r) => (reachedWrite = () => r(undefined)));
  const heldMention = Object.create(Mention);
  heldMention.updateOne = async (...args) => {
    reachedWrite();
    await gate;
    return Mention.updateOne(...args);
  };
  const y = writeMentions(domain, [cand("e3")], { models: { Mention: heldMention, Event }, now });
  await atWrite;
  await writeMentions(domain, [cand("e2", { severity: "critical" })], {
    models: { Mention, Event },
    now,
  });
  release();
  assert.deepEqual(await y, { mentions: 1, events: 1 });
  const m = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m.excerpt, "e3");
  assert.equal(m.severity, "critical", "never lowered by a concurrent writer");
});

test("an excerpt that looks like a field path is stored as text", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  await writeMentions(domain, [cand("$excerpt", { matchedTerms: ["$state"], link: "$$ROOT" })], {
    models: { Mention, Event },
    now,
  });
  const m = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(m.excerpt, "$excerpt");
  assert.deepEqual(m.matchedTerms, ["$state"]);
  assert.equal(m.link, "$$ROOT");
});

test("a change takes the candidate's source over a legacy row", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const models = { Mention, Event };
  await writeMentions(domain, [cand("old", { source: "darkweb", sourceRef: "onion:ab12" })], {
    models,
    now,
  });
  await writeMentions(domain, [cand("new", { source: "onion", sourceRef: "onion:ab12" })], {
    models,
    now,
  });
  assert.equal((await Mention.findOne({ domainId: domain._id }).lean()).source, "onion");
});

test("an event that fails to store does not take the earlier events with it", async (t) => {
  const { Mention, Event, domain } = await seed(t);
  const refused = (docs) => [docs].flat().some((d) => d.payload.sourceRef === "ref-b");
  const flaky = Object.create(Event);
  flaky.insertMany = async (docs, ...rest) => {
    if (refused(docs)) throw new Error("event store down");
    return Event.insertMany(docs, ...rest);
  };
  flaky.create = async (docs, ...rest) => {
    if (refused(docs)) throw new Error("event store down");
    return Event.create(docs, ...rest);
  };
  await assert.rejects(
    writeMentions(
      domain,
      [cand("a text", { sourceRef: "ref-a" }), cand("b text", { sourceRef: "ref-b" })],
      { models: { Mention, Event: flaky }, now }
    ),
    /event store down/
  );
  const stored = await Event.find({ domainId: domain._id }).lean();
  assert.deepEqual(
    stored.map((e) => e.payload.sourceRef),
    ["ref-a"],
    "the first mention's alert is kept"
  );
});
