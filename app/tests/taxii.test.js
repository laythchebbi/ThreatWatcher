require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");

const feeds = require("../src/services/intel/feeds");
const { TLP_AMBER, producerIdentity, indicatorId } = require("../src/services/intel/stix");
const { validate } = require("../src/services/intel/stix-validate");
const { rateLimit } = require("../src/middleware/rate-limit");

const MEDIA = "application/taxii+json;version=2.1";

async function setup(t) {
  rateLimit._reset();
  const models = await withDb(t);
  const { base } = await startApp(t);
  const u = await models.User.create({ email: "x@example.com", passwordHash: "x" });
  const d = await models.Domain.create({ userId: u._id, name: "acme-corp.com", target: 2 });
  const sightings = await models.Sighting.insertMany(
    ["acme-c0rp.com", "acrne-corp.com", "acme-corp.co"].map((lookalike) => ({
      userId: u._id,
      domainId: d._id,
      lookalike,
      severity: "high",
      firstSeenAt: new Date("2026-11-20T00:00:00Z"),
    }))
  );
  const feed = await feeds.getOrCreate(u._id);
  const token = await feeds.issueToken(feed);
  const cid = feed.taxii.collectionId;
  const get = (path, { auth = `Bearer ${token}`, accept = MEDIA, method = "GET" } = {}) =>
    fetch(base + path, {
      method,
      headers: { ...(auth ? { authorization: auth } : {}), ...(accept ? { accept } : {}) },
    });
  const json = async (path, opts) => {
    const res = await get(path, opts);
    return { res, body: /** @type {any} */ (await res.json()) };
  };
  const root = `/taxii2/feed/collections/${cid}`;
  return { models, base, u, d, sightings, feed, token, cid, get, json, root };
}

test("discovery, API root and collections describe one read-only collection", async (t) => {
  const { json, cid } = await setup(t);
  const disc = await json("/taxii2/");
  assert.equal(disc.res.status, 200);
  assert.equal(disc.res.headers.get("content-type"), MEDIA);
  assert.equal(disc.body.default, "http://localhost:3000/taxii2/feed/");
  assert.deepEqual(disc.body.api_roots, ["http://localhost:3000/taxii2/feed/"]);
  assert.ok(disc.body.title);

  const root = await json("/taxii2/feed/");
  assert.deepEqual(root.body.versions, [MEDIA]);
  assert.ok(Number.isInteger(root.body.max_content_length));
  assert.ok(root.body.title);

  const cols = await json("/taxii2/feed/collections/");
  assert.equal(cols.body.collections.length, 1);
  const col = cols.body.collections[0];
  assert.equal(col.id, cid);
  assert.equal(col.can_read, true);
  assert.equal(col.can_write, false);
  assert.deepEqual(col.media_types, ["application/stix+json;version=2.1"]);

  const one = await json(`/taxii2/feed/collections/${cid}/`);
  assert.deepEqual(one.body, col);
});

test("objects returns the marking, the producer and one indicator per lookalike", async (t) => {
  const { json, root, u, sightings } = await setup(t);
  const { res, body } = await json(`${root}/objects/`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), MEDIA);
  assert.equal(body.more, false);
  const ids = body.objects.map((o) => o.id);
  assert.ok(ids.includes(TLP_AMBER.id));
  assert.ok(ids.includes(producerIdentity().id));
  for (const s of sightings) assert.ok(ids.includes(indicatorId(u._id, s._id)));
  assert.equal(body.objects.length, 5);
  for (const o of body.objects) assert.deepEqual(validate(o), [], o.id);
  assert.ok(res.headers.get("x-taxii-date-added-first"));
  assert.ok(res.headers.get("x-taxii-date-added-last"));
});

test("paging with limit and next walks every object once", async (t) => {
  const { json, root } = await setup(t);
  const seen = [];
  let next = "";
  for (let i = 0; i < 10; i++) {
    const { body } = await json(`${root}/objects/?limit=2${next ? `&next=${next}` : ""}`);
    seen.push(...body.objects.map((o) => o.id));
    if (!body.more) break;
    assert.ok(body.next);
    next = encodeURIComponent(body.next);
  }
  assert.equal(seen.length, 5);
  assert.equal(new Set(seen).size, 5);
});

test("match[type], match[id], match[spec_version], match[version] and added_after filter", async (t) => {
  const { json, root, models, u, sightings } = await setup(t);
  const byType = await json(`${root}/objects/?match[type]=indicator`);
  assert.equal(byType.body.objects.length, 3);
  const twoTypes = await json(`${root}/objects/?match[type]=identity,marking-definition`);
  assert.equal(twoTypes.body.objects.length, 2);

  const id = indicatorId(u._id, sightings[0]._id);
  const byId = await json(`${root}/objects/?match[id]=${id}`);
  assert.deepEqual(
    byId.body.objects.map((o) => o.id),
    [id]
  );

  const old = await json(`${root}/objects/?match[spec_version]=2.0`);
  assert.equal(old.body.objects, undefined);
  assert.equal(old.body.more, false);

  const v = byId.body.objects[0].modified;
  assert.equal(
    (await json(`${root}/objects/?match[id]=${id}&match[version]=${v}`)).body.objects.length,
    1
  );
  assert.equal(
    (await json(`${root}/objects/?match[id]=${id}&match[version]=2020-01-01T00:00:00.000Z`)).body
      .objects,
    undefined
  );
  assert.equal((await json(`${root}/objects/?match[version]=all`)).body.objects.length, 5);

  // Make one indicator newer, then ask only for what was added after the first poll.
  const firstLast = (await json(`${root}/objects/`)).res.headers.get("x-taxii-date-added-last");
  await models.StixObject.updateOne(
    { stixId: id },
    { $set: { dateAdded: new Date(Date.parse(firstLast) + 1000) } }
  );
  const fresh = await json(`${root}/objects/?added_after=${encodeURIComponent(firstLast)}`);
  assert.deepEqual(
    fresh.body.objects.map((o) => o.id),
    [id]
  );

  assert.equal((await json(`${root}/objects/?added_after=yesterday`)).res.status, 400);
  assert.equal((await json(`${root}/objects/?limit=0`)).res.status, 400);
  assert.equal((await json(`${root}/objects/?next=%%%`)).res.status, 400);
});

test("object by id, its versions and the manifest", async (t) => {
  const { json, root, u, sightings } = await setup(t);
  const id = indicatorId(u._id, sightings[1]._id);
  const one = await json(`${root}/objects/${id}/`);
  assert.equal(one.res.status, 200);
  assert.equal(one.body.objects.length, 1);
  assert.equal(one.body.objects[0].id, id);
  assert.ok(one.res.headers.get("x-taxii-date-added-first"));

  const versions = await json(`${root}/objects/${id}/versions/`);
  assert.deepEqual(versions.body.versions, [one.body.objects[0].modified]);
  assert.equal(versions.body.more, false);
  assert.ok(versions.res.headers.get("x-taxii-date-added-last"));

  const missing = await json(`${root}/objects/indicator--00000000-0000-4000-8000-000000000000/`);
  assert.equal(missing.res.status, 404);
  assert.equal(missing.body.http_status, "404");

  const man = await json(`${root}/manifest/`);
  assert.equal(man.body.objects.length, 5);
  const rec = man.body.objects.find((r) => r.id === id);
  assert.equal(rec.version, one.body.objects[0].modified);
  assert.equal(rec.media_type, "application/stix+json;version=2.1");
  assert.ok(Date.parse(rec.date_added));
});

test("Basic auth with the token as the password works, as Sentinel's connector sends it", async (t) => {
  const { json, root, token } = await setup(t);
  const basic = `Basic ${Buffer.from(`sentinel:${token}`).toString("base64")}`;
  const { res } = await json(`${root}/objects/`, { auth: basic });
  assert.equal(res.status, 200);
});

test("no token, a wrong token, or a revoked token is 401 with a Basic challenge", async (t) => {
  const { get, root, feed } = await setup(t);
  for (const auth of [null, "Bearer twx_wrong", "Basic bm9wZTpub3Bl"]) {
    const res = await get(`${root}/objects/`, { auth });
    assert.equal(res.status, 401, String(auth));
    assert.match(res.headers.get("www-authenticate"), /^Basic realm="Threat Watcher TAXII"/);
    assert.equal(/** @type {any} */ (await res.json()).http_status, "401");
  }
  await feeds.revokeToken(feed);
  assert.equal((await get("/taxii2/")).status, 401);
});

test("another customer's collection is 404, and their objects never leak", async (t) => {
  const { models, base, get, json } = await setup(t);
  const other = await models.User.create({ email: "o@example.com", passwordHash: "x" });
  const od = await models.Domain.create({ userId: other._id, name: "other.com" });
  await models.Sighting.create({
    userId: other._id,
    domainId: od._id,
    lookalike: "0ther.com",
    severity: "critical",
  });
  const ofeed = await feeds.getOrCreate(other._id);
  const otoken = await feeds.issueToken(ofeed);
  // Their poll fills their collection.
  const theirs = await fetch(
    `${base}/taxii2/feed/collections/${ofeed.taxii.collectionId}/objects/`,
    { headers: { authorization: `Bearer ${otoken}`, accept: MEDIA } }
  );
  assert.equal(theirs.status, 200);
  // Our token cannot see their collection.
  const res = await get(`/taxii2/feed/collections/${ofeed.taxii.collectionId}/objects/`);
  assert.equal(res.status, 404);
  const cols = await json("/taxii2/feed/collections/");
  assert.ok(!JSON.stringify(cols.body).includes(ofeed.taxii.collectionId));
});

test("an unacceptable Accept is 406; writes are 405; unknown paths are TAXII 404s", async (t) => {
  const { get, root } = await setup(t);
  assert.equal((await get(`${root}/objects/`, { accept: "text/html" })).status, 406);
  for (const accept of ["application/taxii+json", "application/json", "*/*", null]) {
    assert.equal((await get(`${root}/objects/`, { accept })).status, 200, String(accept));
  }
  const post = await get(`${root}/objects/`, { method: "POST" });
  assert.equal(post.status, 405);
  assert.match(post.headers.get("allow"), /GET/);
  const del = await get(`${root}/objects/x/`, { method: "DELETE" });
  assert.equal(del.status, 405);
  const nope = await get("/taxii2/feed/nothing/");
  assert.equal(nope.status, 404);
  assert.equal(nope.headers.get("content-type"), MEDIA);
});

test("a token is rate limited", async (t) => {
  const { get } = await setup(t);
  let last;
  for (let i = 0; i < 125; i++) last = await get("/taxii2/");
  assert.equal(last.status, 429);
});
