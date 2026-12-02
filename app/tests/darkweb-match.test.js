require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { itemRef } = require("../src/services/darkweb/refs");
const {
  candidatesForItems,
  matchItemsForAllDomains,
  runLeaks,
} = require("../src/services/watch/leaks");

const now = new Date("2026-11-30T00:00:00Z");
const domain = { name: "acme-corp.com", terms: ["acme bank"] };

const ransom = (description) => ({
  sourceKind: "ransomlook",
  group: "lockbit",
  title: "Victim post",
  body: description,
  pageUrl: "https://www.ransomlook.io/group/lockbit",
});

test("ransomlook items are critical on the domain or a customer term, else high", () => {
  const [a] = candidatesForItems(domain, [ransom("data of acme-corp.com published")]);
  const [b] = candidatesForItems(domain, [ransom("the acme-corp group was listed")]);
  const [c] = candidatesForItems(domain, [ransom("acme bank customers exposed")]);
  assert.equal(a.severity, "critical");
  assert.equal(a.source, "ransomware");
  assert.equal(b.severity, "high");
  assert.equal(c.severity, "critical");
  assert.equal(a.link, "https://www.ransomlook.io/group/lockbit");
});

test("a telegram item links to its post", () => {
  const [c] = candidatesForItems(domain, [
    {
      sourceKind: "telegram",
      pageUrl: "https://t.me/acmeleaks/42",
      title: "",
      body: "new acme-corp dump",
    },
  ]);
  assert.equal(c.link, "https://t.me/acmeleaks/42");
  assert.equal(c.source, "telegram");
  assert.equal(c.sourceRef, "https://t.me/acmeleaks/42");
});

test("a telegram excerpt holds the post text once", () => {
  const body =
    "Fresh combo list for acme-corp.com staff, 4k lines, posted by the usual seller today";
  const [c] = candidatesForItems(domain, [
    {
      sourceKind: "telegram",
      pageUrl: "https://t.me/acmeleaks/43",
      // The reader derives the title from the first 80 characters of the post.
      title: body.slice(0, 80),
      body,
    },
  ]);
  assert.equal(c.excerpt, body);
});

test("an onion item never exposes the address in excerpt, ref, link or event", async (t) => {
  const { User, Domain, Mention, Event } = await withDb(t);
  const user = await User.create({ email: "o@example.com", passwordHash: "x" });
  const d = await Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: now,
  });
  const item = {
    sourceKind: "onion",
    pageUrl: "http://abcdefghij234567.onion/post/1",
    title: "dump",
    body: "mirror at http://abcdefghij234567.onion/files has acme-corp.com logins",
  };
  const [c] = candidatesForItems(d, [item]);
  assert.equal("link" in c, false);
  assert.doesNotMatch(JSON.stringify(c), /\.onion/);
  assert.match(c.excerpt, /\[onion address\]/);
  await matchItemsForAllDomains([item], { models: { Domain, Mention, Event }, now });
  const m = await Mention.findOne({ domainId: d._id }).lean();
  assert.doesNotMatch(m.excerpt, /\.onion/);
  assert.equal(m.source, "onion");
  assert.match(m.sourceRef, /^onion:[0-9a-f]{16}$/);
  assert.equal(m.link, undefined);
  const ev = await Event.findOne({ domainId: d._id }).lean();
  assert.doesNotMatch(ev.payload.excerpt, /\.onion/);
});

test("an onion address straddling the excerpt window edge leaves no fragment", () => {
  const label = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
  assert.equal(label.length, 56);
  const body = `acme-corp.com ${"y".repeat(156)} http://${label}.onion/x ${"z".repeat(100)}`;
  const [c] = candidatesForItems(domain, [
    { sourceKind: "onion", pageUrl: "http://q.onion/1", title: "t", body },
  ]);
  assert.doesNotMatch(c.excerpt, /\.onion/);
  assert.ok(!c.excerpt.includes(label));
  assert.ok(!c.excerpt.includes(label.slice(0, 20)), c.excerpt);
});

test("matchItemsForAllDomains skips suppliers and flags a pre-baseline domain", async (t) => {
  const { User, Domain, Mention, Event } = await withDb(t);
  const user = await User.create({ email: "m@example.com", passwordHash: "x" });
  const own = await Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: null,
  });
  const sup = await Domain.create({
    userId: user._id,
    name: "acme-corp.net",
    kind: "supplier",
    baselineDoneAt: now,
  });
  const r = await matchItemsForAllDomains(
    [{ sourceKind: "web", pageUrl: "https://paste.example/1", title: "x", body: "acme-corp.com" }],
    { models: { Domain, Mention, Event }, now }
  );
  assert.equal(r.mentions, 1);
  assert.equal(await Mention.countDocuments({ domainId: sup._id }), 0);
  const ev = await Event.findOne({ domainId: own._id }).lean();
  assert.equal(ev.payload.baseline, true);
});

test("a domain added after the item was stored gets one baseline mention, then silence", async (t) => {
  const { User, Domain, DarkwebPage, Mention, Event } = await withDb(t);
  const models = { DarkwebPage, Mention, Event };
  const user = await User.create({ email: "b@example.com", passwordHash: "x" });
  await DarkwebPage.create({
    sourceUrl: "https://t.me/s/acmeleaks",
    pageUrl: "https://t.me/acmeleaks/42",
    sourceKind: "telegram",
    title: "post",
    body: "acme-corp.com combolist",
    crawledAt: now,
  });
  const domain = await Domain.create({ userId: user._id, name: "acme-corp.com" });
  const first = await runLeaks(domain, { models, now, since: null, baseline: true });
  assert.equal(first.mentions, 1);
  assert.equal(first.events, 1);
  const stored = await Mention.findOne({ domainId: domain._id }).lean();
  assert.equal(stored.source, "telegram");
  assert.equal(
    stored.sourceRef,
    itemRef({ sourceKind: "telegram", pageUrl: "https://t.me/acmeleaks/42" })
  );
  assert.equal(stored.link, "https://t.me/acmeleaks/42");
  const ev = await Event.findOne({ domainId: domain._id }).lean();
  assert.equal(ev.payload.baseline, true);
  const second = await runLeaks(domain, { models, now, since: null, baseline: true });
  assert.equal(second.events, 0);
});

test("the watch cycle and the source job racing on one item raise one mention and one event", async (t) => {
  const { User, Domain, DarkwebPage, Mention, Event } = await withDb(t);
  await Mention.syncIndexes();
  const models = { Domain, DarkwebPage, Mention, Event };
  const user = await User.create({ email: "r@example.com", passwordHash: "x" });
  const domain = await Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    baselineDoneAt: now,
  });
  const item = {
    sourceUrl: "https://leaks.example.net/board",
    pageUrl: "https://leaks.example.net/board/7",
    sourceKind: "web",
    title: "Post 7",
    body: "post 7 lists acme-corp.com staff logins",
    crawledAt: now,
  };
  await DarkwebPage.create(item);
  const [a, b] = await Promise.all([
    runLeaks(domain.toObject(), { models, now, since: null }),
    matchItemsForAllDomains([item], { models, now }),
  ]);
  assert.equal(a.mentions + b.mentions, 1);
  assert.equal(await Mention.countDocuments({ domainId: domain._id }), 1);
  assert.equal(await Event.countDocuments({ domainId: domain._id, kind: "leak_mention" }), 1);
});

test("web and onion pages ignore counters and relative times; Telegram keeps exact text", async (t) => {
  const { User, Domain, Mention, Event } = await withDb(t);
  await Mention.syncIndexes();
  const models = { Domain, Mention, Event };
  const user = await User.create({ email: "n@example.com", passwordHash: "x" });
  const d = await Domain.create({ userId: user._id, name: "acme-corp.com", baselineDoneAt: now });
  const later = new Date(now.getTime() + 3600_000);
  const text = (age, views) =>
    `Posted ${age} hours ago, ${views} views: acme-corp.com staff logins`;
  const kinds = [
    { sourceKind: "web", pageUrl: "https://board.example/t/1" },
    { sourceKind: "onion", pageUrl: "http://abcdefghij234567.onion/t/1" },
  ];
  for (const k of kinds) {
    await matchItemsForAllDomains([{ ...k, title: "", body: text(3, "1,204") }], { models, now });
    const m = await Mention.findOne({ domainId: d._id, source: k.sourceKind });
    await Mention.updateOne({ _id: m._id }, { state: "dismissed" });
    const r = await matchItemsForAllDomains([{ ...k, title: "", body: text(5, "1,377") }], {
      models,
      now: later,
    });
    assert.equal(r.events, 0, `${k.sourceKind}: no second event`);
    const after = await Mention.findById(m._id).lean();
    assert.equal(after.state, "dismissed", `${k.sourceKind}: stays dismissed`);
    assert.match(after.excerpt, /3 hours ago/, `${k.sourceKind}: stored excerpt unchanged`);
  }
  const exact = [
    { sourceKind: "telegram", pageUrl: "https://t.me/acmeleaks/5", title: "" },
    { sourceKind: "ransomlook", group: "lockbit", title: "Acme Corp", pageUrl: "x" },
  ];
  for (const k of exact) {
    await matchItemsForAllDomains([{ ...k, body: text(3, "1,204") }], { models, now });
    const r = await matchItemsForAllDomains([{ ...k, body: text(5, "1,377") }], {
      models,
      now: later,
    });
    assert.equal(r.events, 1, `${k.sourceKind}: exact hashing`);
  }
  assert.equal(await Event.countDocuments({ domainId: d._id }), 6);
});
