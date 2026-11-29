require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const { withDb } = require("./helpers/db");
const WatchedPerson = require("../src/models/watchedPerson");
const PersonMatch = require("../src/models/personMatch");
const people = require("../src/services/people");
const { purgeMatches } = require("../src/services/people/retention");
const { claimPerson, createPeopleScheduler } = require("../src/services/people/scheduler");

const NOW = new Date("2026-11-29T12:00:00Z");
const DAY = 24 * 3600_000;
const userId = new mongoose.Types.ObjectId();

async function setup(t) {
  await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  const add = (firstName) =>
    people.addPerson(
      { _id: userId },
      {
        firstName,
        lastName: "Haddad-Lévesque",
        consentGivenBy: "self",
        consentGivenAt: "2026-11-01",
        scope: "leak",
        noticeRead: "on",
      },
      NOW
    );
  return { a: (await add("Nadia")).person, b: (await add("Omar")).person };
}

const match = (personId, ref, seenDaysAgo) => {
  const seen = new Date(NOW.getTime() - seenDaysAgo * DAY);
  return {
    userId,
    personId,
    source: "leak",
    ref,
    variant: "full",
    firstSeenAt: seen,
    lastSeenAt: seen,
    expiresAt: people.expiresAt(seen),
  };
};

test("retention is 180 days after the match was last seen", () => {
  assert.equal(people.RETENTION_DAYS, 180);
  assert.equal(people.expiresAt(NOW).getTime() - NOW.getTime(), 180 * DAY);
});

test("purge deletes expired matches and matches of removed people", async (t) => {
  const { a } = await setup(t);
  const gone = new mongoose.Types.ObjectId();
  await PersonMatch.insertMany([
    match(a._id, "old", 181),
    match(a._id, "edge", 180),
    match(a._id, "recent", 10),
    match(gone, "orphan", 1),
  ]);
  const r = await purgeMatches({ now: NOW });
  assert.deepEqual(r, { expired: 2, orphans: 1 });
  const left = (await PersonMatch.find().lean()).map((x) => x.ref);
  assert.deepEqual(left, ["recent"]);
});

test("the TTL index on expiresAt exists so MongoDB also removes expired rows", async (t) => {
  await setup(t);
  const idx = await PersonMatch.collection.indexes();
  const ttl = idx.find((i) => i.key.expiresAt === 1);
  assert.equal(ttl.expireAfterSeconds, 0);
});

test("claimPerson takes due people once, and retakes a stale claim", async (t) => {
  const { a, b } = await setup(t);
  await WatchedPerson.updateOne({ _id: b._id }, { nextRunAt: new Date(NOW.getTime() + DAY) });
  const first = await claimPerson(NOW);
  assert.equal(String(first._id), String(a._id));
  assert.equal(await claimPerson(NOW), null, "a is claimed, b is not due");
  const later = new Date(NOW.getTime() + 21 * 60_000);
  assert.equal(String((await claimPerson(later))._id), String(a._id), "stale claim retaken");
});

test("a tick purges and runs every due person", async (t) => {
  const { a } = await setup(t);
  await PersonMatch.create(match(a._id, "old", 200));
  const ran = [];
  const scheduler = createPeopleScheduler({
    runPersonWatch: async (p) => {
      ran.push(String(p._id));
      await WatchedPerson.updateOne(
        { _id: p._id },
        { runningSince: null, nextRunAt: new Date(NOW.getTime() + DAY) }
      );
    },
    deps: {},
    now: () => NOW,
  });
  const started = await scheduler.tick();
  await scheduler.stop();
  assert.equal(started, 2);
  assert.equal(ran.length, 2);
  assert.equal(await PersonMatch.countDocuments(), 0);
});
