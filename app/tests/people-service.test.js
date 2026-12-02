require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const mongoose = require("mongoose");
const { withDb } = require("./helpers/db");
const WatchedPerson = require("../src/models/watchedPerson");
const PersonMatch = require("../src/models/personMatch");
const people = require("../src/services/people");

const NOW = new Date("2026-11-29T12:00:00Z");
const user = { _id: new mongoose.Types.ObjectId() };
const form = (extra = {}) => ({
  firstName: " Nadia ",
  lastName: "Haddad-Lévesque",
  otherNames: "Nadia Haddad\nN. Lévesque",
  consentGivenBy: "Nadia Haddad-Lévesque",
  consentGivenAt: "2026-11-20",
  scope: ["registration", "certificate", "leak"],
  consentReference: "HR file 2026-114",
  noticeRead: "on",
  ...extra,
});

async function db(t) {
  const models = await withDb(t);
  await WatchedPerson.syncIndexes();
  await PersonMatch.syncIndexes();
  return models;
}

test("a person is stored with the full consent record and nothing else", async (t) => {
  await db(t);
  const r = await people.addPerson(user, form(), NOW);
  assert.ok(r.person, r.error);
  const p = await WatchedPerson.findById(r.person._id).lean();
  assert.equal(p.firstName, "Nadia");
  assert.deepEqual(p.otherNames, ["Nadia Haddad", "N. Lévesque"]);
  assert.equal(p.consent.givenBy, "Nadia Haddad-Lévesque");
  assert.equal(p.consent.givenAt.toISOString(), "2026-11-20T00:00:00.000Z");
  assert.deepEqual(p.consent.scope, ["registration", "certificate", "leak"]);
  assert.equal(p.consent.noticeVersion, people.NOTICE_VERSION);
  assert.equal(p.consent.reference, "HR file 2026-114");
  assert.equal(String(p.consent.recordedBy), String(user._id));
  assert.equal(p.consent.recordedAt.toISOString(), NOW.toISOString());
  for (const k of ["email", "phone", "jobTitle", "birthDate"]) assert.equal(p[k], undefined);
});

test("consent is required: who, when, what, and the notice tick", async (t) => {
  await db(t);
  const cases = [
    [{ consentGivenBy: "" }, /who consented/i],
    [{ consentGivenAt: "" }, /date/i],
    [{ consentGivenAt: "2026-12-01" }, /future/i],
    [{ scope: [] }, /at least one/i],
    [{ scope: "everything" }, /at least one/i],
    [{ noticeRead: undefined }, /privacy notice/i],
    [{ firstName: "" }, /first name/i],
    [{ lastName: "x".repeat(61) }, /60/],
    [{ otherNames: "a b\nc d\ne f\ng h" }, /three/i],
  ];
  for (const [extra, re] of cases) {
    const r = await people.addPerson(user, form(extra), NOW);
    assert.ok(r.error, JSON.stringify(extra));
    assert.match(r.error, re);
  }
  assert.equal(await WatchedPerson.countDocuments(), 0);
});

test("a single scope value from a form is accepted", async (t) => {
  await db(t);
  const r = await people.addPerson(user, form({ scope: "leak" }), NOW);
  assert.deepEqual(r.person.consent.scope, ["leak"]);
});

test("at most 20 people per account", async (t) => {
  await db(t);
  for (let i = 0; i < people.MAX_PEOPLE; i++)
    assert.ok((await people.addPerson(user, form({ firstName: `P${i}x` }), NOW)).person);
  const r = await people.addPerson(user, form(), NOW);
  assert.match(r.error, /20/);
});

test("removing a person deletes every stored match, and only theirs", async (t) => {
  await db(t);
  const a = (await people.addPerson(user, form(), NOW)).person;
  const b = (await people.addPerson(user, form({ firstName: "Omar" }), NOW)).person;
  const match = (personId, ref) => ({
    userId: user._id,
    personId,
    source: "registration",
    ref,
    variant: "full",
    firstSeenAt: NOW,
    lastSeenAt: NOW,
    expiresAt: new Date(NOW.getTime() + 86400_000),
  });
  await PersonMatch.insertMany([
    match(a._id, "x.com"),
    match(a._id, "y.com"),
    match(b._id, "z.com"),
  ]);
  const other = { _id: new mongoose.Types.ObjectId() };
  assert.equal(await people.removePerson(other, a._id), false, "not another account's person");
  assert.equal(await PersonMatch.countDocuments({ personId: a._id }), 2);
  assert.equal(await people.removePerson(user, a._id), true);
  assert.equal(await WatchedPerson.exists({ _id: a._id }), null);
  assert.equal(await PersonMatch.countDocuments({ personId: a._id }), 0);
  assert.equal(await PersonMatch.countDocuments({ personId: b._id }), 1);
});

test("listPeople returns the account's people with open counts and recent matches", async (t) => {
  await db(t);
  const a = (await people.addPerson(user, form(), NOW)).person;
  await PersonMatch.create({
    userId: user._id,
    personId: a._id,
    source: "leak",
    ref: "darkweb:http://x.onion/1",
    variant: "full",
    excerpt: "…",
    severity: "high",
    firstSeenAt: NOW,
    lastSeenAt: NOW,
    expiresAt: new Date(NOW.getTime() + 86400_000),
  });
  const list = await people.listPeople(user);
  assert.equal(list.length, 1);
  assert.equal(list[0].open, 1);
  assert.equal(list[0].matches[0].source, "leak");
  assert.equal((await people.listPeople({ _id: new mongoose.Types.ObjectId() })).length, 0);
  assert.equal(await people.dismissMatch(user, list[0].matches[0]._id), true);
  assert.equal((await people.listPeople(user))[0].open, 0);
});

test("the person model refuses an empty consent scope and a fourth other name", async (t) => {
  await db(t);
  const base = {
    userId: user._id,
    firstName: "A",
    lastName: "B",
    consent: {
      givenBy: "A B",
      givenAt: NOW,
      scope: [],
      noticeVersion: "x",
      recordedBy: user._id,
      recordedAt: NOW,
    },
  };
  await assert.rejects(WatchedPerson.create(base), /no source/);
  await assert.rejects(
    WatchedPerson.create({
      ...base,
      otherNames: ["a", "b", "c", "d"],
      consent: { ...base.consent, scope: ["leak"] },
    }),
    /three/
  );
});
