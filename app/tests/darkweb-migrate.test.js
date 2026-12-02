require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const { withDb } = require("./helpers/db");
const WatchedPerson = require("../src/models/watchedPerson");
const PersonMatch = require("../src/models/personMatch");
const people = require("../src/services/people");
const { runPersonWatch } = require("../src/services/people/watch");
const { itemRef } = require("../src/services/darkweb/refs");
const { hashExcerpt } = require("../src/services/watch/severity");
const { runOnionMigration } = require("../src/services/darkweb/migrate");

const NOW = new Date("2026-12-01T10:00:00Z");
const PAGE = "http://leakforumexample.onion/t/88412";
const EXCERPT = "seen at leakforumexample.onion/t/88412 with j.doe@acme-corp.com";
const id = () => new mongoose.Types.ObjectId();

test("migration rewrites every stored onion value and is idempotent", async (t) => {
  const models = await withDb(t);
  const { Mention, Event, ActionLog } = models;
  const PM = PersonMatch;
  const userId = id();
  const domainId = id();
  const ref = itemRef({ pageUrl: PAGE });
  const mention = await Mention.create({
    userId,
    domainId,
    source: "darkweb",
    sourceRef: `darkweb:${PAGE}`,
    excerpt: EXCERPT,
    excerptHash: hashExcerpt(EXCERPT),
    matchedTerms: ["acme"],
  });
  // A hibp mention and a non-url darkweb ref stay as they are.
  await Mention.create({
    userId,
    domainId,
    source: "hibp",
    sourceRef: "hibp:Adobe",
    excerpt: "plain",
    excerptHash: hashExcerpt("plain"),
  });
  await Mention.create({
    userId,
    domainId,
    source: "darkweb",
    sourceRef: "darkweb:p2",
    excerpt: "plain",
    excerptHash: hashExcerpt("plain"),
  });
  await Event.create({
    userId,
    domainId,
    mentionId: mention._id,
    kind: "leak_mention",
    severity: "high",
    payload: { source: "darkweb", sourceRef: `darkweb:${PAGE}`, excerpt: EXCERPT },
  });
  await PM.create({
    userId,
    personId: id(),
    source: "leak",
    ref: `darkweb:${PAGE}`,
    variant: "full",
    excerpt: EXCERPT,
    firstSeenAt: NOW,
    lastSeenAt: NOW,
    expiresAt: new Date(NOW.getTime() + 1e9),
  });
  await ActionLog.create({
    userId,
    domainId,
    subject: "mention",
    subjectId: mention._id,
    label: `darkweb:${PAGE}`,
    action: "dismiss",
  });

  const first = await runOnionMigration({ models });
  assert.deepEqual(first, { mentions: 1, events: 1, personMatches: 1, actions: 1 });

  const m = await Mention.findById(mention._id).lean();
  assert.equal(m.sourceRef, ref);
  assert.match(m.sourceRef, /^onion:[0-9a-f]{16}$/);
  assert.ok(!/\.onion/i.test(m.excerpt));
  assert.equal(m.excerptHash, hashExcerpt(m.excerpt));
  const e = await Event.findOne({ kind: "leak_mention" }).lean();
  assert.equal(e.payload.sourceRef, ref);
  assert.ok(!/\.onion/i.test(e.payload.excerpt));
  const pm = await PM.findOne().lean();
  assert.equal(pm.ref, ref);
  assert.ok(!/\.onion/i.test(pm.excerpt));
  assert.equal((await ActionLog.findOne().lean()).label, ref);
  assert.equal((await Mention.findOne({ sourceRef: "darkweb:p2" }).lean()).sourceRef, "darkweb:p2");

  const second = await runOnionMigration({ models });
  assert.deepEqual(second, { mentions: 0, events: 0, personMatches: 0, actions: 0 });
});

test("migration also redacts defanged and gateway forms in stored text", async (t) => {
  const models = await withDb(t);
  const { Mention, Event } = models;
  const addr = "pz5dzw6xqhwxqtudnfavs5bshlgw7vl5o2lrwbsxtnt5lyfskafmwjqd";
  const text = `mirror at ${addr}[.]onion and https://${addr}.onion.ly/x`;
  const userId = id();
  const domainId = id();
  const mention = await Mention.create({
    userId,
    domainId,
    source: "darkweb",
    sourceRef: "darkweb:p9",
    excerpt: text,
    excerptHash: hashExcerpt(text),
  });
  await Event.create({
    userId,
    domainId,
    mentionId: mention._id,
    kind: "leak_mention",
    severity: "high",
    payload: { source: "darkweb", sourceRef: "darkweb:p9", excerpt: text },
  });
  const r = await runOnionMigration({ models });
  assert.equal(r.mentions, 1);
  assert.equal(r.events, 1);
  const m = await Mention.findById(mention._id).lean();
  assert.equal(m.excerpt, "mirror at [onion address] and https://[onion address]/x");
  assert.equal(m.excerptHash, hashExcerpt(m.excerpt));
  assert.ok(!(await Event.findOne().lean()).payload.excerpt.includes(addr));
  assert.deepEqual(await runOnionMigration({ models }), {
    mentions: 0,
    events: 0,
    personMatches: 0,
    actions: 0,
  });
});

test("a rewritten ref that collides keeps the newer row and deletes the older", async (t) => {
  const models = await withDb(t);
  const { Mention } = models;
  const PM = PersonMatch;
  const userId = id();
  const domainId = id();
  const personId = id();
  const ref = itemRef({ pageUrl: PAGE });
  const old = new Date("2026-11-01T00:00:00Z");
  const mk = (sourceRef, lastSeenAt, more = {}) =>
    Mention.create({
      userId,
      domainId,
      source: "darkweb",
      sourceRef,
      excerpt: "x",
      excerptHash: hashExcerpt("x"),
      lastSeenAt,
      firstSeenAt: lastSeenAt,
      ...more,
    });
  const older = await mk(`darkweb:${PAGE}`, old, {
    state: "dismissed",
    dismissedAtSeverity: "high",
    severity: "high",
  });
  const newer = await mk(ref, NOW, { severity: "medium" });
  const { Event, ActionLog } = models;
  await Event.create({
    userId,
    domainId,
    mentionId: older._id,
    kind: "leak_mention",
    severity: "high",
    payload: { sourceRef: `darkweb:${PAGE}`, excerpt: "x" },
  });
  await ActionLog.create({
    userId,
    domainId,
    subject: "mention",
    subjectId: older._id,
    label: `darkweb:${PAGE}`,
    action: "dismiss",
  });
  const pmBase = {
    userId,
    personId,
    source: "leak",
    variant: "full",
    firstSeenAt: old,
    expiresAt: new Date(NOW.getTime() + 1e9),
  };
  await PM.create({ ...pmBase, ref, lastSeenAt: old, state: "dismissed", severity: "high" });
  await PM.create({ ...pmBase, ref: `darkweb:${PAGE}`, lastSeenAt: NOW });

  const r = await runOnionMigration({ models });
  assert.equal(r.mentions, 1);
  const rows = await Mention.find().lean();
  assert.equal(rows.length, 1);
  assert.equal(String(rows[0]._id), String(newer._id));
  assert.equal(rows[0].state, "dismissed");
  assert.equal(rows[0].dismissedAtSeverity, "high");
  assert.equal(rows[0].severity, "high");
  assert.equal(rows[0].firstSeenAt.toISOString(), old.toISOString());
  assert.equal(String((await Event.findOne().lean()).mentionId), String(newer._id));
  assert.equal(String((await ActionLog.findOne().lean()).subjectId), String(newer._id));
  assert.equal((await ActionLog.findOne().lean()).label, ref);
  const pms = await PM.find().lean();
  assert.equal(pms.length, 1);
  assert.equal(pms[0].ref, ref);
  assert.equal(pms[0].lastSeenAt.toISOString(), NOW.toISOString());
  assert.equal(pms[0].state, "dismissed");
  assert.equal(pms[0].severity, "high");
});

test("people watch stores an onion: ref and a redacted excerpt for an onion page", async (t) => {
  const models = await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  const userId = id();
  await models.Domain.create({ userId, name: "acme-corp.com", terms: ["Acme"] });
  const added = await people.addPerson(
    { _id: userId },
    {
      firstName: "Nadia",
      lastName: "Haddad-Lévesque",
      consentGivenBy: "Nadia Haddad-Lévesque",
      consentGivenAt: "2026-11-20",
      scope: ["leak"],
      noticeRead: "on",
    },
    NOW
  );
  assert.ok(added.person, added.error);
  await models.DarkwebPage.create({
    sourceUrl: "http://forum.onion",
    pageUrl: PAGE,
    title: "dump",
    body: "fresh combo: Nadia Haddad-Lévesque (acme-corp.com) at leakforumexample.onion/t/1",
    crawledAt: new Date(NOW.getTime() - 3600_000),
  });
  const free = { take: async () => {} };
  await runPersonWatch(added.person, {
    cache: new Map(),
    buckets: { crtsh: free, certspotter: free },
    now: NOW,
    log: { info() {}, warn() {}, error() {} },
  });
  const row = await PersonMatch.findOne({ source: "leak" }).lean();
  assert.ok(row);
  assert.equal(row.ref, itemRef({ pageUrl: PAGE }));
  assert.match(row.ref, /^onion:/);
  assert.ok(!/\.onion/i.test(row.excerpt));
  assert.match(row.excerpt, /\[onion address\]/);
});

test("people watch leaves no onion fragment when an address straddles the excerpt window", async (t) => {
  const models = await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  const userId = id();
  await models.Domain.create({ userId, name: "acme-corp.com", terms: ["Acme"] });
  const added = await people.addPerson(
    { _id: userId },
    {
      firstName: "Nadia",
      lastName: "Haddad-Lévesque",
      consentGivenBy: "Nadia Haddad-Lévesque",
      consentGivenAt: "2026-11-20",
      scope: ["leak"],
      noticeRead: "on",
    },
    NOW
  );
  assert.ok(added.person, added.error);
  const host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
  // The window ends part way through the address, so only a label fragment would be left.
  for (const [i, pad] of [34, 38, 42, 46, 50].entries()) {
    await models.DarkwebPage.create({
      sourceUrl: "s",
      pageUrl: `http://x${i}.example/p`,
      body: `${host} ${"a ".repeat(pad / 2)}Nadia Haddad-Lévesque (acme-corp.com) ${"b ".repeat(pad / 2)}${host}`,
      crawledAt: new Date(NOW.getTime() - 3600_000),
    });
  }
  const free = { take: async () => {} };
  await runPersonWatch(added.person, {
    cache: new Map(),
    buckets: { crtsh: free, certspotter: free },
    now: NOW,
    log: { info() {}, warn() {}, error() {} },
  });
  const rows = await PersonMatch.find({ source: "leak" }).lean();
  assert.equal(rows.length, 5);
  for (const row of rows) {
    assert.ok(!/\.onion|abcdefghij|\.on\b|[a-z0-9]{16,}/i.test(row.excerpt), row.excerpt);
  }
});
