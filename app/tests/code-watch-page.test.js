require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");
const CodeWatch = require("../src/models/codeWatch");
const CodeSighting = require("../src/models/codeSighting");
const { parseLines } = require("../src/schemas/code-watch");
const { eventLabel } = require("../src/lib/view-helpers");

const PW = "correct horse battery";
beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function signedIn(t, email = "p@example.com") {
  const models = await withDb(t);
  await Promise.all([CodeWatch.syncIndexes(), CodeSighting.syncIndexes()]);
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  const user = await models.User.findOne({ email });
  return { ...models, ...app, user };
}

test("parseLines reads platform:name lines and reports the bad ones", () => {
  const ok = parseLines("npm:@acme/sdk\n\n pypi:Acme_Tools \nnuget:Acme.Sdk", [
    "npm",
    "pypi",
    "nuget",
  ]);
  assert.deepEqual(ok.items, [
    { platform: "npm", name: "@acme/sdk" },
    { platform: "pypi", name: "Acme_Tools" },
    { platform: "nuget", name: "Acme.Sdk" },
  ]);
  assert.deepEqual(ok.errors, []);
  const bad = parseLines("docker:acme\nnpm:bad name\nnpm", ["npm"]);
  assert.equal(bad.items.length, 0);
  assert.equal(bad.errors.length, 3);
  const many = parseLines(Array.from({ length: 21 }, (_, i) => `npm:p${i}`).join("\n"), ["npm"]);
  assert.match(many.errors[0], /at most 20/);
});

test("the event kind has a plain label", () => {
  assert.notEqual(eventLabel("code_lookalike"), "code_lookalike");
});

test("the page needs sign-in and shows the opt-in form and the sidebar entry", async (t) => {
  const { base, fetchWithCookies } = await signedIn(t);
  const anon = await fetch(`${base}/code-watch`, { redirect: "manual" });
  assert.equal(anon.status, 302);
  assert.match(anon.headers.get("location"), /^\/login\?next=/);
  const res = await fetchWithCookies("/code-watch");
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /name="enabled"/);
  assert.match(html, /name="ownPackages"/);
  assert.match(html, /name="ownAccounts"/);
  assert.match(html, /href="\/code-watch"/);
  assert.match(html, /Off/);
});

test("saving turns the watch on, stores both lists and schedules a run", async (t) => {
  const { post, user } = await signedIn(t);
  const res = await post("/code-watch/settings", {
    enabled: "on",
    ownPackages: "npm:@acme/sdk\npypi:acme-tools",
    ownAccounts: "github:Acme-Corp",
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("location"), "/code-watch?saved=1");
  const w = await CodeWatch.findOne({ userId: user._id }).lean();
  assert.equal(w.enabled, true);
  assert.deepEqual(w.ownPackages, [
    { ecosystem: "npm", name: "@acme/sdk" },
    { ecosystem: "pypi", name: "acme-tools" },
  ]);
  assert.deepEqual(w.ownAccounts, [{ platform: "github", name: "acme-corp" }]);
  assert.ok(w.nextRunAt && +w.nextRunAt <= Date.now());

  const off = await post("/code-watch/settings", { ownPackages: "", ownAccounts: "" });
  assert.equal(off.status, 302);
  const w2 = await CodeWatch.findOne({ userId: user._id }).lean();
  assert.equal(w2.enabled, false);
  assert.deepEqual(w2.ownPackages, []);
});

test("a bad line is refused with 400 and nothing is saved", async (t) => {
  const { post, user } = await signedIn(t);
  const res = await post("/code-watch/settings", {
    enabled: "on",
    ownPackages: "github:acme",
    ownAccounts: "",
  });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Your packages, line 1:/);
  assert.equal(await CodeWatch.countDocuments({ userId: user._id }), 0);
});

test("Run now queues a run, but not within 10 minutes of the last one or when off", async (t) => {
  const { post, user } = await signedIn(t);
  const off = await post("/code-watch/run", {});
  assert.equal(off.headers.get("location"), "/code-watch?error=off");
  await CodeWatch.create({
    userId: user._id,
    enabled: true,
    nextRunAt: new Date(Date.now() + 3600_000),
    lastRunAt: new Date(Date.now() - 60 * 60_000),
  });
  const ok = await post("/code-watch/run", {});
  assert.equal(ok.headers.get("location"), "/code-watch?queued=1");
  const w = await CodeWatch.findOne({ userId: user._id }).lean();
  assert.ok(+w.nextRunAt <= Date.now());
  await CodeWatch.updateOne({ userId: user._id }, { lastRunAt: new Date() });
  const soon = await post("/code-watch/run", {});
  assert.equal(soon.headers.get("location"), "/code-watch?error=recent");
});

test("findings are listed with a built link; Dismiss, Reopen and Ours change state", async (t) => {
  const { post, fetchWithCookies, user } = await signedIn(t);
  await CodeWatch.create({ userId: user._id, enabled: true });
  const s = await CodeSighting.create({
    userId: user._id,
    platform: "npm",
    assetType: "package",
    name: "acmecorp-login",
    key: "acmecorp-login",
    url: "https://www.npmjs.com/package/acmecorp-login",
    owner: "mallory",
    match: { kind: "contains", term: "acmecorp" },
    severity: "medium",
  });
  const html = await (await fetchWithCookies("/code-watch")).text();
  assert.match(html, /acmecorp-login/);
  assert.match(html, /href="https:\/\/www\.npmjs\.com\/package\/acmecorp-login"/);
  assert.match(html, /rel="noopener noreferrer"/);

  assert.equal((await post(`/code-watch/sightings/${s._id}/dismiss`, {})).status, 302);
  let row = await CodeSighting.findById(s._id).lean();
  assert.equal(row.state, "dismissed");
  assert.equal(row.dismissedAtSeverity, "medium");
  await post(`/code-watch/sightings/${s._id}/reopen`, {});
  row = await CodeSighting.findById(s._id).lean();
  assert.equal(row.state, "open");
  await post(`/code-watch/sightings/${s._id}/ours`, {});
  row = await CodeSighting.findById(s._id).lean();
  assert.equal(row.state, "ignored");
  const w = await CodeWatch.findOne({ userId: user._id }).lean();
  assert.deepEqual(w.ownAccounts, [{ platform: "npm", name: "mallory" }]);
});

test("a link that is not https is never rendered as a link", async (t) => {
  const { fetchWithCookies, user } = await signedIn(t);
  await CodeSighting.create({
    userId: user._id,
    platform: "npm",
    name: "acme-x",
    key: "acme-x",
    url: "javascript:alert(1)",
  });
  const html = await (await fetchWithCookies("/code-watch")).text();
  assert.match(html, /acme-x/);
  assert.doesNotMatch(html, /javascript:alert/);
});

test("another account's finding cannot be changed", async (t) => {
  const { post, User } = await signedIn(t);
  const other = await User.create({ email: "o@example.com", passwordHash: "x" });
  const s = await CodeSighting.create({
    userId: other._id,
    platform: "npm",
    name: "acme-x",
    key: "acme-x",
  });
  const res = await post(`/code-watch/sightings/${s._id}/dismiss`, {});
  assert.equal(res.status, 404);
  assert.equal((await CodeSighting.findById(s._id).lean()).state, "open");
  assert.equal((await post(`/code-watch/sightings/not-an-id/dismiss`, {})).status, 404);
  assert.equal((await post(`/code-watch/sightings/${s._id}/explode`, {})).status, 404);
});

test("deleting the account deletes its code watch and code sightings", async (t) => {
  const { post, user } = await signedIn(t);
  await CodeWatch.create({ userId: user._id, enabled: true });
  await CodeSighting.create({ userId: user._id, platform: "npm", name: "acme-x", key: "acme-x" });
  const res = await post("/settings/account/delete", { typedEmail: "p@example.com", password: PW });
  assert.equal(res.status, 302);
  assert.equal(await CodeWatch.countDocuments(), 0);
  assert.equal(await CodeSighting.countDocuments(), 0);
});
