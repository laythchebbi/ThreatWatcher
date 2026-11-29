require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const { unzip } = require("./helpers/unzip");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const evidenceRoutes = require("../src/routes/evidence");
const EvidencePackage = require("../src/models/evidencePackage");
const custody = require("../src/services/evidence/custody");
const { deleteAccount } = require("../src/services/account");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };

// Every build in this file uses stubs: no network, no TSA.
const stubDeps = {
  capture: async () => ({
    startedAt: new Date(),
    finalUrl: null,
    error: "ECONNREFUSED",
    exchanges: [],
  }),
  dns: async (name) => ({
    name,
    queriedAt: new Date().toISOString(),
    resolvers: [],
    records: { A: ["203.0.113.7"] },
    errors: {},
  }),
  rdap: async () => ({ error: "http_404", status: 404, body: null }),
  tsaUrls: ["https://tsa.test/tsr"],
  timestamp: async () => ({
    ok: true,
    reply: Buffer.from("tok"),
    genTime: new Date(),
    serial: "1",
    certsPem: "",
    problems: [],
  }),
  now: () => new Date(),
};

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
  evidenceRoutes._setDeps(stubDeps);
});

async function setup(t, { verified = true } = {}) {
  const models = await withDb(t);
  await EvidencePackage.syncIndexes(); // withDb drops the db after each test, indexes with it
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  if (verified)
    await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    target: 1,
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  const mk = (lookalike) =>
    models.Sighting.create({
      userId: user._id,
      domainId: domain._id,
      lookalike,
      severity: "high",
      dns: { resolves: true, a: ["203.0.113.7"], mx: [], ns: [] },
    });
  const sighting = await mk("acme-c0rp.com");
  const url = `/domains/${domain._id}/sightings/${sighting._id}/evidence`;
  return { ...models, ...app, user, domain, sighting, url, mk };
}

const pending = (over) => ({
  folder: "f",
  requestedBy: "p@example.com",
  requestedAt: new Date(),
  status: "building",
  ...over,
});

test("a capture builds in the background and downloads as a logged zip", async (t) => {
  const { post, fetchWithCookies, url, sighting } = await setup(t);
  const res = await post(url, {}, { headers: { accept: "text/html" } });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get("location"), url);
  await evidenceRoutes._settled();

  const list = await (await fetchWithCookies(url, json)).json();
  assert.equal(list.packages.length, 1);
  assert.equal(list.packages[0].status, "ready");

  const page = await (await fetchWithCookies(url)).text();
  assert.match(page, /acme-c0rp\.com/);
  assert.match(page, /Sealed/);
  const pid = list.packages[0].id;
  assert.ok(page.includes(`${url}/${pid}/download`));

  const dl = await fetchWithCookies(`${url}/${pid}/download`);
  assert.equal(dl.status, 200);
  assert.equal(dl.headers.get("content-type"), "application/zip");
  assert.match(
    dl.headers.get("content-disposition"),
    /^attachment; filename="evidence-acme-c0rp\.com-\d{8}T\d{6}Z\.zip"$/
  );
  assert.equal(dl.headers.get("cache-control"), "no-store");
  const files = unzip(Buffer.from(await dl.arrayBuffer()));
  const logName = [...files.keys()].find((n) => n.endsWith("/custody-log.txt"));
  const log = files.get(logName).data.toString();
  assert.match(log, /\tp@example\.com\tpackage\.downloaded\t/);
  assert.equal(custody.verify(log).ok, true);
  assert.ok([...files.keys()].some((n) => n.endsWith("/summary.fr.txt")));
  assert.equal(
    (await EvidencePackage.findOne({ sightingId: sighting._id }).lean()).custody.at(-1).action,
    "package.downloaded"
  );
});

test("another user's sighting is 404 on the page, the build and the download", async (t) => {
  const { fetchWithCookies, post, User, Domain, Sighting, url } = await setup(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirs = await Domain.create({ userId: other._id, name: "other.example" });
  const ts = await Sighting.create({
    userId: other._id,
    domainId: theirs._id,
    lookalike: "other-x.example",
  });
  const theirPkg = await EvidencePackage.create(
    pending({
      userId: other._id,
      domainId: theirs._id,
      sightingId: ts._id,
      lookalike: "other-x.example",
      status: "ready",
    })
  );
  const theirUrl = `/domains/${theirs._id}/sightings/${ts._id}/evidence`;
  assert.equal((await fetchWithCookies(theirUrl, json)).status, 404);
  assert.equal((await post(theirUrl, {}, json)).status, 404);
  assert.equal((await fetchWithCookies(`${theirUrl}/${theirPkg._id}/download`)).status, 404);
  // their package id under my sighting is still 404
  assert.equal((await fetchWithCookies(`${url}/${theirPkg._id}/download`)).status, 404);
  assert.equal(await EvidencePackage.countDocuments({ sightingId: ts._id }), 1);
});

test("unverified accounts can look but not capture", async (t) => {
  const { fetchWithCookies, post, url } = await setup(t, { verified: false });
  assert.equal((await fetchWithCookies(url)).status, 200);
  const res = await post(url, {}, json);
  assert.equal(res.status, 403);
  assert.equal(await EvidencePackage.countDocuments({}), 0);
});

test("one capture at a time per lookalike, two per account; stale ones expire", async (t) => {
  const { post, user, domain, sighting, url, mk } = await setup(t);
  const ids = { userId: user._id, domainId: domain._id, lookalike: "x" };
  await EvidencePackage.create(pending({ ...ids, sightingId: sighting._id }));
  const busy = await post(url, {}, json);
  assert.equal(busy.status, 409);
  assert.equal((await busy.json()).error, "busy");

  // a build left over from a restart no longer blocks, and shows as failed
  await EvidencePackage.updateMany({}, { requestedAt: new Date(Date.now() - 11 * 60_000) });
  const second = await mk("acme-corp.co");
  const third = await mk("acme-corp.net");
  await EvidencePackage.create(pending({ ...ids, sightingId: second._id }));
  await EvidencePackage.create(pending({ ...ids, sightingId: third._id }));
  const limited = await post(url, {}, json);
  assert.equal(limited.status, 429);
  const stale = await EvidencePackage.findOne({ sightingId: sighting._id }).lean();
  assert.equal(stale.status, "failed");
  assert.equal(stale.error, "interrupted");
});

test("HEAD on a download is refused and logs nothing", async (t) => {
  const { post, fetchWithCookies, url } = await setup(t);
  await post(url, {}, json);
  await evidenceRoutes._settled();
  const [{ id }] = (await (await fetchWithCookies(url, json)).json()).packages;
  const before = (await EvidencePackage.findById(id).lean()).custody.length;
  const res = await fetchWithCookies(`${url}/${id}/download`, { method: "HEAD" });
  assert.equal(res.status, 405);
  assert.equal((await EvidencePackage.findById(id).lean()).custody.length, before);
});

test("parallel capture requests start one build", async (t) => {
  const { post, url, sighting } = await setup(t);
  const results = await Promise.all([1, 2, 3, 4].map(() => post(url, {}, json)));
  await evidenceRoutes._settled();
  assert.equal(results.filter((r) => r.status === 202).length, 1);
  assert.ok(results.every((r) => r.status === 202 || r.status === 409));
  assert.equal(await EvidencePackage.countDocuments({ sightingId: sighting._id }), 1);
});

test("a package still building cannot be downloaded", async (t) => {
  const { fetchWithCookies, user, domain, sighting, url } = await setup(t);
  const pkg = await EvidencePackage.create(
    pending({
      userId: user._id,
      domainId: domain._id,
      sightingId: sighting._id,
      lookalike: "acme-c0rp.com",
    })
  );
  assert.equal((await fetchWithCookies(`${url}/${pkg._id}/download`)).status, 409);
});

test("the domain page links each lookalike to its evidence", async (t) => {
  const { fetchWithCookies, domain, url } = await setup(t);
  const html = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.ok(html.includes(`href="${url}"`));
});

test("packages go with their domain and with the account", async (t) => {
  const { post, user, domain, sighting, User } = await setup(t);
  const ids = {
    userId: user._id,
    domainId: domain._id,
    sightingId: sighting._id,
    lookalike: "x",
    status: "ready",
  };
  await EvidencePackage.create(pending(ids));
  await post(`/domains/${domain._id}/delete`, {});
  assert.equal(await EvidencePackage.countDocuments({}), 0);

  await EvidencePackage.create(pending(ids));
  const fresh = await User.findById(user._id);
  assert.equal(
    await deleteAccount(fresh, { typedEmail: "p@example.com", password: PW }),
    "deleted"
  );
  assert.equal(await EvidencePackage.countDocuments({}), 0);
});
