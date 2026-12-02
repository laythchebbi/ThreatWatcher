require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const { withDb } = require("./helpers/db");
const WatchedPerson = require("../src/models/watchedPerson");
const PersonMatch = require("../src/models/personMatch");
const people = require("../src/services/people");
const { itemRef } = require("../src/services/darkweb/refs");
const { runPersonWatch } = require("../src/services/people/watch");

const NOW = new Date("2026-11-29T12:00:00Z");
const HOUR = 3600_000;
const userId = new mongoose.Types.ObjectId();
const free = { take: async () => {} };
const buckets = { crtsh: free, certspotter: free };

function resolverFor(names, { wildcardTld } = {}) {
  const set = new Set(names);
  const calls = [];
  const fail = async () => {
    throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
  };
  return {
    calls,
    async resolve4(n) {
      calls.push(n);
      if (set.has(n) || (wildcardTld && n.endsWith(`.${wildcardTld}`))) return ["203.0.113.7"];
      return fail();
    },
    resolveMx: fail,
    resolveNs: fail,
  };
}

function crtsh(rows, calls = []) {
  return async (url) => {
    calls.push(String(url));
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify(rows),
      json: async () => rows,
    };
  };
}

function capture() {
  const lines = [];
  const rec = (level) => (obj, msg) => lines.push(JSON.stringify({ level, obj, msg }));
  return { lines, info: rec("info"), warn: rec("warn"), error: rec("error") };
}

async function setup(t, personExtra = {}) {
  const models = await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  await models.Domain.create({ userId, name: "acme-corp.com", terms: ["Acme"] });
  const r = await people.addPerson(
    { _id: userId },
    {
      firstName: "Nadia",
      lastName: "Haddad-Lévesque",
      consentGivenBy: "Nadia Haddad-Lévesque",
      consentGivenAt: "2026-11-20",
      scope: ["registration", "lookalike", "certificate", "leak"],
      noticeRead: "on",
      ...personExtra,
    },
    NOW
  );
  assert.ok(r.person, r.error);
  return { ...models, person: r.person };
}

function deps(extra = {}) {
  return {
    resolver: resolverFor([]),
    fetchImpl: crtsh([]),
    cache: new Map(),
    buckets,
    now: NOW,
    log: capture(),
    ...extra,
  };
}

async function seedSources(models, domain) {
  await models.Sighting.create({
    userId,
    domainId: domain._id,
    lookalike: "nadiahaddadlevesque-acme.com",
  });
  await models.Sighting.create({ userId, domainId: domain._id, lookalike: "acme-corp-login.com" });
  await models.DarkwebPage.create({
    sourceUrl: "http://forum.onion",
    pageUrl: "http://forum.onion/t/1",
    title: "dump",
    body: "fresh combo: Nadia Haddad-Lévesque (acme-corp.com) mot de passe Hiver2026",
    crawledAt: new Date(NOW.getTime() - HOUR),
  });
}

test("baseline run finds the name in all four sources", async (t) => {
  const m = await setup(t);
  const domain = await m.Domain.findOne();
  await seedSources(m, domain);
  const certCalls = [];
  const r = await runPersonWatch(
    m.person,
    deps({
      resolver: resolverFor(["nadiahaddadlevesque.com"]),
      fetchImpl: crtsh(
        [
          {
            name_value: "mail.nadia-haddadlevesque.net\nunrelated.com",
            not_before: "2026-11-01",
            issuer_name: "R11",
            id: 1,
          },
        ],
        certCalls
      ),
    })
  );
  assert.equal(r.stored, 4);
  assert.match(certCalls[0], /crt\.sh\/\?q=%25nadiahaddadlevesque%25/);
  const rows = await PersonMatch.find().sort({ source: 1 }).lean();
  const by = Object.fromEntries(rows.map((x) => [x.source, x]));
  assert.deepEqual(Object.keys(by).sort(), ["certificate", "leak", "lookalike", "registration"]);
  assert.equal(by.registration.ref, "nadiahaddadlevesque.com");
  assert.equal(by.registration.severity, "medium");
  assert.equal(by.lookalike.ref, "nadiahaddadlevesque-acme.com");
  assert.equal(by.lookalike.severity, "high");
  assert.equal(by.certificate.ref, "mail.nadia-haddadlevesque.net");
  assert.equal(by.leak.ref, itemRef({ pageUrl: "http://forum.onion/t/1" }));
  assert.equal(by.leak.severity, "critical");
  assert.match(by.leak.excerpt, /Nadia Haddad-Lévesque/);
  assert.ok(by.leak.excerpt.length <= 200);
  for (const row of rows) {
    assert.equal(row.baseline, true);
    assert.equal(row.expiresAt.getTime(), NOW.getTime() + 180 * 24 * HOUR);
    assert.equal(String(row.userId), String(userId));
  }
  const p = await WatchedPerson.findById(m.person._id).lean();
  assert.equal(p.baselineDoneAt.toISOString(), NOW.toISOString());
  assert.equal(p.lastRunAt.toISOString(), NOW.toISOString());
  assert.equal(p.lastRun.stored, 4);
  assert.equal(p.runningSince, null);
  assert.ok(p.nextRunAt.getTime() > NOW.getTime() + 5 * HOUR);
});

test("only consented sources are searched", async (t) => {
  const m = await setup(t, { scope: "leak" });
  await seedSources(m, await m.Domain.findOne());
  const resolver = resolverFor(["nadiahaddadlevesque.com"]);
  const certCalls = [];
  const r = await runPersonWatch(m.person, deps({ resolver, fetchImpl: crtsh([], certCalls) }));
  assert.equal(resolver.calls.length, 0, "no DNS");
  assert.equal(certCalls.length, 0, "no certificate search");
  assert.equal(r.stored, 1);
  assert.equal((await PersonMatch.findOne()).source, "leak");
});

test("a common name only counts next to the brand", async (t) => {
  const m = await setup(t, {
    firstName: "Jean",
    lastName: "Tremblay",
    consentGivenBy: "Jean Tremblay",
  });
  const domain = await m.Domain.findOne();
  await m.DarkwebPage.create({
    sourceUrl: "s",
    pageUrl: "p1",
    body: "Jean Tremblay, plombier à Laval",
    crawledAt: NOW,
  });
  await m.DarkwebPage.create({
    sourceUrl: "s",
    pageUrl: "p2",
    body: "Jean Tremblay, VP Finance chez Acme",
    crawledAt: NOW,
  });
  await m.Sighting.create({ userId, domainId: domain._id, lookalike: "jeantremblay.com" });
  const resolver = resolverFor(["jeantremblay.com", "jeantremblay-acmecorp.com"]);
  await runPersonWatch(m.person, deps({ resolver }));
  assert.ok(
    !resolver.calls.includes("jeantremblay.com"),
    "no bare-name registrations for a common name"
  );
  const refs = (await PersonMatch.find().lean()).map((x) => x.ref).sort();
  assert.deepEqual(refs, [itemRef({ pageUrl: "p2" }), "jeantremblay-acmecorp.com"].sort());
});

test("a second run refreshes matches, adds new ones outside the baseline, reads only new pages", async (t) => {
  const m = await setup(t, { scope: ["registration", "leak"] });
  await seedSources(m, await m.Domain.findOne());
  const resolver = resolverFor(["nadiahaddadlevesque.com"]);
  await runPersonWatch(m.person, deps({ resolver }));
  const later = new Date(NOW.getTime() + 6 * HOUR);
  await m.DarkwebPage.create({
    sourceUrl: "s",
    pageUrl: "new",
    body: "Haddad-Levesque, Nadia",
    crawledAt: new Date(later.getTime() - HOUR),
  });
  const fresh = await WatchedPerson.findById(m.person._id).lean();
  const r = await runPersonWatch(fresh, deps({ resolver, now: later }));
  assert.equal(r.stored, 1, "only the new page is new");
  const rows = await PersonMatch.find().lean();
  assert.equal(rows.length, 3);
  const reg = rows.find((x) => x.source === "registration");
  assert.equal(reg.lastSeenAt.toISOString(), later.toISOString());
  assert.equal(reg.firstSeenAt.toISOString(), NOW.toISOString());
  assert.equal(reg.baseline, true);
  const added = rows.find((x) => x.ref === itemRef({ pageUrl: "new" }));
  assert.equal(added.baseline, false);
  assert.equal(added.variant, "reversed");
  assert.equal(added.alertedAt, null);
});

test("a telegram leak excerpt holds the post text once", async (t) => {
  const m = await setup(t, { scope: ["leak"] });
  const body = "combo: Nadia Haddad-Lévesque (acme-corp.com) shared in this channel today";
  await m.DarkwebPage.create({
    sourceUrl: "https://t.me/s/acmeleaks",
    pageUrl: "https://t.me/acmeleaks/9",
    sourceKind: "telegram",
    title: body.slice(0, 80),
    body,
    crawledAt: new Date(NOW.getTime() - HOUR),
  });
  await runPersonWatch(m.person, deps());
  const row = await PersonMatch.findOne({ source: "leak" }).lean();
  assert.equal(row.excerpt.split("Nadia Haddad-Lévesque").length - 1, 1, row.excerpt);
});

test("wildcard TLDs are not counted as registrations", async (t) => {
  const m = await setup(t, { scope: "registration" });
  await runPersonWatch(m.person, deps({ resolver: resolverFor([], { wildcardTld: "io" }) }));
  assert.equal(await PersonMatch.countDocuments(), 0);
});

test("at most 25 new matches per run; the run is marked capped", async (t) => {
  const m = await setup(t, { scope: "lookalike" });
  const domain = await m.Domain.findOne();
  await m.Sighting.insertMany(
    Array.from({ length: 30 }, (_, i) => ({
      userId,
      domainId: domain._id,
      lookalike: `nadiahaddadlevesque${i}.com`,
    }))
  );
  const r = await runPersonWatch(m.person, deps());
  assert.equal(r.stored, 25);
  assert.equal(r.capped, true);
  assert.equal(await PersonMatch.countDocuments(), 25);
  assert.equal((await WatchedPerson.findById(m.person._id).lean()).lastRun.capped, true);
});

test("another account's sightings are never read", async (t) => {
  const m = await setup(t, { scope: "lookalike" });
  const other = await m.Domain.create({ userId: new mongoose.Types.ObjectId(), name: "other.com" });
  await m.Sighting.create({
    userId: other.userId,
    domainId: other._id,
    lookalike: "nadiahaddadlevesque.com",
  });
  await runPersonWatch(m.person, deps());
  assert.equal(await PersonMatch.countDocuments(), 0);
});

test("logs and stored errors never carry the name", async (t) => {
  const m = await setup(t);
  await seedSources(m, await m.Domain.findOne());
  const log = capture();
  const boom = async (url) => {
    throw new Error(`fetch failed for ${url} (Nadia Haddad-Lévesque)`);
  };
  const resolver = {
    resolve4: async (n) => {
      throw new Error(`resolver exploded on ${n}`);
    },
    resolveMx: async () => [],
    resolveNs: async () => [],
  };
  await runPersonWatch(m.person, deps({ fetchImpl: boom, resolver, log }));
  const all = log.lines.join("\n");
  assert.match(all, /person watch step failed/, "the certificate failure was logged");
  assert.doesNotMatch(all, /nadia|haddad|levesque|lévesque/i);
  const p = await WatchedPerson.findById(m.person._id).lean();
  assert.doesNotMatch(p.lastRun.errors.join(" "), /nadia|haddad|levesque/i);
  assert.match(all, new RegExp(String(m.person._id)));
});
