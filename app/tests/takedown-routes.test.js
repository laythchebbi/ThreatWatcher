require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const channels = require("../src/services/takedown/channels");
const account = require("../src/services/account");

const PW = "correct horse battery";
const json = { headers: { accept: "application/json" } };
const html = { headers: { accept: "text/html" } };

// Every channel request lands here; a test that expects none asserts the list stayed empty.
let calls = [];
channels._setFetch(async (url, init) => {
  calls.push({ url: String(url), body: JSON.parse(init.body || "null") });
  return Response.json({ message: "Successfully reported", uuid: "nc-1" });
});

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
  calls = [];
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "p@example.com", password: PW });
  await models.User.updateOne({ email: "p@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "p@example.com" });
  const domain = await models.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    nextWatchAt: new Date(Date.now() + 3600_000),
    baselineDoneAt: new Date(),
  });
  const sighting = await models.Sighting.create({
    userId: user._id,
    domainId: domain._id,
    lookalike: "acme-c0rp.com",
    severity: "high",
    similarity: 0.9,
    dns: { resolves: true, a: ["203.0.113.7"], mx: [], ns: ["ns1.example-dns.net"] },
    rdap: { registrar: "Example Registrar, Inc." },
    http: { status: 200, title: "Acme sign in", hasPasswordForm: true, fetchedAt: new Date() },
  });
  return { ...models, ...app, user, domain, sighting };
}

/** Open a case through the form; `ladder` may repeat, which the shared post helper cannot do. */
async function openCase(app, sighting, { ladder = ["netcraft"] } = {}) {
  const body = [
    `sightingId=${sighting._id}`,
    "followUpHours=24",
    ...ladder.map((l) => `ladder=${l}`),
  ];
  const res = await app.fetchWithCookies("/takedowns", {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
    body: body.join("&"),
  });
  assert.equal(res.status, 201);
  return (await res.json()).id;
}

test("signed out: pages redirect to sign-in and the API answers 401", async (t) => {
  await withDb(t);
  const { fetchWithCookies } = await startApp(t);
  const page = await fetchWithCookies("/takedowns", { headers: { accept: "text/html" } });
  assert.equal(page.status, 302);
  assert.match(page.headers.get("location"), /^\/login/);
  assert.equal((await fetchWithCookies("/takedowns", json)).status, 401);
});

test("the domain page links each open lookalike to a new case; the form lists the ladder", async (t) => {
  const { fetchWithCookies, domain, sighting } = await setup(t);
  const page = await (await fetchWithCookies(`/domains/${domain._id}`)).text();
  assert.match(page, new RegExp(`/takedowns/new\\?sighting=${sighting._id}`));
  const form = await fetchWithCookies(`/takedowns/new?sighting=${sighting._id}`);
  assert.equal(form.status, 200);
  const html = await form.text();
  assert.match(html, /Netcraft/);
  assert.match(html, /NetBeacon/);
  assert.match(html, /nothing is sent automatically/i);
  assert.match(html, /value="netcraft" checked/);
  assert.doesNotMatch(html, /value="cloudflare" checked/);
});

test("opening a case prepares a draft and sends nothing", async (t) => {
  const { fetchWithCookies, post, TakedownCase, sighting } = await setup(t);
  const res = await post(
    "/takedowns",
    { sightingId: String(sighting._id), ladder: "netcraft", followUpHours: "24" },
    html
  );
  assert.equal(res.status, 302);
  const id = res.headers.get("location").split("/").pop();
  const c = await TakedownCase.findById(id);
  assert.equal(c.reports[0].status, "draft");
  assert.equal(c.followUpHours, 24);
  assert.equal(calls.length, 0);
  const page = await (await fetchWithCookies(`/takedowns/${id}`)).text();
  assert.match(page, /Confirm and submit/);
  assert.match(page, /Waiting for you/);
  // A second case for the same lookalike is refused.
  const again = await post(
    "/takedowns",
    { sightingId: String(sighting._id), ladder: "netcraft" },
    json
  );
  assert.equal(again.status, 409);
});

test("nothing goes out without the confirmation tick", async (t) => {
  const { post, TakedownCase, sighting, ...app } = await setup(t);
  const id = await openCase({ post, ...app }, sighting);
  const c = await TakedownCase.findById(id);
  const rid = c.reports[0]._id;
  const refused = await post(`/takedowns/${id}/reports/${rid}/confirm`, { body: "x" }, json);
  assert.equal(refused.status, 400);
  assert.deepEqual(await refused.json(), { error: "confirm_required" });
  assert.equal(calls.length, 0);
  assert.equal((await TakedownCase.findById(id)).reports[0].status, "draft");

  const ok = await post(
    `/takedowns/${id}/reports/${rid}/confirm`,
    { confirm: "yes", body: "Checked text for Netcraft" },
    json
  );
  assert.equal(ok.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://report.netcraft.com/api/v3/report/urls");
  assert.equal(calls[0].body.reason, "Checked text for Netcraft");
  const sent = (await TakedownCase.findById(id)).reports[0];
  assert.equal(sent.status, "sent");
  assert.equal(sent.externalId, "nc-1");
  // Confirming twice does not submit twice.
  const twice = await post(`/takedowns/${id}/reports/${rid}/confirm`, { confirm: "yes" }, json);
  assert.equal(twice.status, 409);
  assert.equal(calls.length, 1);
});

test("'I sent it myself' records a hand-sent report without the API", async (t) => {
  const { post, TakedownCase, sighting, ...app } = await setup(t);
  const id = await openCase({ post, ...app }, sighting);
  const rid = (await TakedownCase.findById(id)).reports[0]._id;
  await post(`/takedowns/${id}/reports/${rid}/confirm`, { confirm: "yes", manual: "yes" }, json);
  assert.equal(calls.length, 0);
  const r = (await TakedownCase.findById(id)).reports[0];
  assert.equal(r.status, "sent");
  assert.equal(r.mode, "manual");
});

test("statuses: refused moves on, removed records the time and the board shows it", async (t) => {
  const { post, fetchWithCookies, TakedownCase, sighting, ...app } = await setup(t);
  const id = await openCase({ post, fetchWithCookies, ...app }, sighting, {
    ladder: ["netcraft", "netbeacon"],
  });
  let c = await TakedownCase.findById(id);
  await post(
    `/takedowns/${id}/reports/${c.reports[0]._id}/confirm`,
    { confirm: "yes", manual: "yes" },
    json
  );
  await post(
    `/takedowns/${id}/reports/${c.reports[0]._id}/refused`,
    { note: "not phishing" },
    json
  );
  c = await TakedownCase.findById(id);
  assert.equal(c.reports[0].status, "refused");
  assert.equal(c.reports[1].channel, "netbeacon");
  await post(`/takedowns/${id}/reports/${c.reports[1]._id}/confirm`, { confirm: "yes" }, json);
  await post(`/takedowns/${id}/reports/${c.reports[1]._id}/acknowledged`, {}, json);
  await post(`/takedowns/${id}/reports/${c.reports[1]._id}/removed`, {}, json);
  c = await TakedownCase.findById(id);
  assert.equal(c.state, "removed");
  assert.equal(c.removals.length, 1);
  const board = await (await fetchWithCookies("/takedowns")).text();
  assert.match(board, /median time to takedown/);
  assert.match(board, /Removed, watching/);
  const page = await (await fetchWithCookies(`/takedowns/${id}`)).text();
  assert.match(page, /Site is back: reopen/);
});

test("ICANN escalation needs a registrar report; the notice says so", async (t) => {
  const { post, TakedownCase, sighting, ...app } = await setup(t);
  const id = await openCase({ post, ...app }, sighting);
  const res = await post(`/takedowns/${id}/escalate`, {}, html);
  assert.equal(res.status, 302);
  assert.match(res.headers.get("location"), /n=registrar_not_reported/);
  assert.equal((await TakedownCase.findById(id)).reports.length, 1);
});

test("another user's case and sighting are 404", async (t) => {
  const { post, fetchWithCookies, User, Domain, Sighting, TakedownCase, sighting, ...app } =
    await setup(t);
  const id = await openCase({ post, fetchWithCookies, ...app }, sighting);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const theirDomain = await Domain.create({ userId: other._id, name: "other.example" });
  const theirs = await Sighting.create({
    userId: other._id,
    domainId: theirDomain._id,
    lookalike: "0ther.example",
  });
  assert.equal((await fetchWithCookies(`/takedowns/new?sighting=${theirs._id}`, json)).status, 404);
  assert.equal(
    (await post("/takedowns", { sightingId: String(theirs._id), ladder: "netcraft" }, json)).status,
    404
  );
  await TakedownCase.updateOne({ _id: id }, { $set: { userId: other._id } });
  assert.equal((await fetchWithCookies(`/takedowns/${id}`, json)).status, 404);
  assert.equal((await post(`/takedowns/${id}/close`, {}, json)).status, 404);
  assert.equal((await fetchWithCookies("/takedowns/not-an-id", json)).status, 404);
});

test("settings: keys are write-only, '-' clears one", async (t) => {
  const { post, fetchWithCookies, TakedownSettings, user } = await setup(t);
  const save = (extra) =>
    post(
      "/takedowns/settings",
      {
        reporterName: "SOC",
        reporterEmail: "soc@acme.test",
        followUpHours: "12",
        cloudflareAccountId: "0123456789abcdef0123456789abcdef",
        cloudflareApiToken: "",
        ...extra,
      },
      html
    );
  assert.equal((await save({ cloudflareApiToken: "secret-token-1234" })).status, 302);
  let s = await TakedownSettings.findOne({ userId: user._id });
  assert.equal(s.cloudflare.apiToken, "secret-token-1234");
  assert.equal(s.followUpHours, 12);
  const page = await (await fetchWithCookies("/takedowns/settings")).text();
  assert.doesNotMatch(page, /secret-token-1234/);
  assert.match(page, /stored, ending 1234/);
  await save({}); // empty keeps the key
  assert.equal(
    (await TakedownSettings.findOne({ userId: user._id })).cloudflare.apiToken,
    "secret-token-1234"
  );
  await save({ cloudflareApiToken: "-" });
  s = await TakedownSettings.findOne({ userId: user._id });
  assert.equal(s.cloudflare.apiToken, undefined);
  const bad = await save({ reporterEmail: "not-an-email" });
  assert.match(bad.headers.get("location"), /n=settings_invalid/);
});

test("deleting the domain or the account deletes its cases and settings", async (t) => {
  const { post, TakedownCase, TakedownSettings, domain, sighting, user, ...app } = await setup(t);
  await openCase({ post, ...app }, sighting);
  await TakedownSettings.create({ userId: user._id, followUpHours: 10 });
  await post(`/domains/${domain._id}/delete`, {});
  assert.equal(await TakedownCase.countDocuments(), 0);
  const fresh = await app.User.findById(user._id);
  assert.equal(
    await account.deleteAccount(fresh, { typedEmail: fresh.email, password: PW }),
    "deleted"
  );
  assert.equal(await TakedownSettings.countDocuments(), 0);
});
