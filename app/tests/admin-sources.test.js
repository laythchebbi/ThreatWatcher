process.env.ADMIN_EMAILS = "boss@example.com";
require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";
const html = { headers: { accept: "text/html" } };
const V3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";
const ONION = `http://${V3.slice(0, 56)}.onion/post/1`;

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t, email = "boss@example.com") {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email, password: PW });
  await models.User.updateOne({ email }, { emailVerifiedAt: new Date() });
  await models.DarkwebSource.create({
    url: "https://www.ransomlook.io/api/recent/100",
    kind: "ransomlook",
    builtin: true,
    title: "RansomLook",
    lastItems: 7,
  });
  return { ...models, ...app };
}

test("an admin sees the built-in RansomLook row and the rules note", async (t) => {
  const { fetchWithCookies } = await setup(t);
  const res = await fetchWithCookies("/admin/sources", html);
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.match(page, /RansomLook/);
  assert.match(page, /public pages only/i);
  assert.match(page, /never signs in/i);
  assert.doesNotMatch(page, /[–—]/, "no em or en dashes");
});

test("adding a telegram link creates a telegram source with its channel", async (t) => {
  const { post, DarkwebSource, User } = await setup(t);
  const res = await post("/admin/sources", { url: "https://t.me/acmeleaks", title: "Acme" });
  assert.equal(res.status, 302);
  const s = await DarkwebSource.findOne({ kind: "telegram" });
  assert.equal(s.channel, "acmeleaks");
  assert.equal(s.url, "https://t.me/s/acmeleaks");
  assert.equal(s.title, "Acme");
  assert.equal(s.enabled, true);
  assert.ok(s.nextReadAt);
  const boss = await User.findOne({ email: "boss@example.com" });
  assert.equal(String(s.addedBy), String(boss._id));
});

test("a private channel link is refused with the message and 400", async (t) => {
  const { post, DarkwebSource } = await setup(t);
  const res = await post("/admin/sources", { url: "https://t.me/+abc" });
  assert.equal(res.status, 400);
  assert.match(
    await res.text(),
    /Private channels need a signed-in Telegram account, which this version does not use\./
  );
  assert.equal(await DarkwebSource.countDocuments({ kind: "telegram" }), 0);
});

test("a duplicate source is refused and a long title is cut off", async (t) => {
  const { post, DarkwebSource } = await setup(t);
  await post("/admin/sources", { url: "https://t.me/acmeleaks" });
  const dup = await post("/admin/sources", { url: "t.me/acmeleaks" });
  assert.equal(dup.status, 400);
  assert.match(await dup.text(), /That source is already in the list\./);
  await post("/admin/sources", { url: "https://example.com/a", title: "x".repeat(300) });
  const w = await DarkwebSource.findOne({ kind: "web" });
  assert.equal(w.title.length, 120);
});

test("deleting the built-in row is 400; deleting a web source removes its pages", async (t) => {
  const { post, DarkwebSource, DarkwebPage } = await setup(t);
  const builtin = await DarkwebSource.findOne({ builtin: true });
  const res = await post(`/admin/sources/${builtin._id}/delete`, {});
  assert.equal(res.status, 400);
  assert.equal(await DarkwebSource.countDocuments({ builtin: true }), 1);

  await post("/admin/sources", { url: "https://example.com/feed" });
  const web = await DarkwebSource.findOne({ kind: "web" });
  await DarkwebPage.create({
    sourceUrl: web.url,
    pageUrl: "https://example.com/feed/1",
    body: "x",
  });
  await DarkwebPage.create({
    sourceUrl: "https://other.example/",
    pageUrl: "https://o/1",
    body: "y",
  });
  const del = await post(`/admin/sources/${web._id}/delete`, {});
  assert.equal(del.status, 302);
  assert.equal(await DarkwebSource.countDocuments({ kind: "web" }), 0);
  assert.equal(await DarkwebPage.countDocuments({ sourceUrl: web.url }), 0);
  assert.equal(await DarkwebPage.countDocuments({ sourceUrl: "https://other.example/" }), 1);
});

test("disable then enable flips enabled, including the built-in row", async (t) => {
  const { post, DarkwebSource } = await setup(t);
  const s = await DarkwebSource.findOne({ builtin: true });
  await post(`/admin/sources/${s._id}/disable`, {});
  assert.equal((await DarkwebSource.findById(s._id)).enabled, false);
  await post(`/admin/sources/${s._id}/enable`, {});
  assert.equal((await DarkwebSource.findById(s._id)).enabled, true);
  const bad = await post("/admin/sources/not-an-id/enable", {});
  assert.equal(bad.status, 404);
});

test("the list shows items kept and the last error", async (t) => {
  const { fetchWithCookies, DarkwebSource, DarkwebPage } = await setup(t);
  const s = await DarkwebSource.create({
    url: "https://example.com/p",
    kind: "web",
    lastError: "timeout talking to host",
    lastErrorAt: new Date("2026-11-30T10:00:00Z"),
  });
  await DarkwebPage.create({ sourceUrl: s.url, pageUrl: "https://example.com/p/1", body: "a" });
  await DarkwebPage.create({ sourceUrl: s.url, pageUrl: "https://example.com/p/2", body: "b" });
  const page = await (await fetchWithCookies("/admin/sources", html)).text();
  assert.match(page, /timeout talking to host/);
  assert.match(page, /2026-11-30 10:00/);
  assert.match(page, /data-kept="2"/);
});

test("admin search shows the raw onion link that the customer page hides", async (t) => {
  const { fetchWithCookies, DarkwebPage, Domain, Mention, User } = await setup(t);
  await DarkwebPage.create({
    sourceUrl: ONION,
    pageUrl: ONION,
    title: "Acme dump <b>x</b>",
    body: "selling acme bank access today",
    sourceKind: "onion",
  });
  const res = await fetchWithCookies("/admin/search?q=acme", html);
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.ok(page.includes(ONION), "raw onion url");
  assert.match(page, /selling acme bank access today/);
  assert.match(page, /Acme dump &lt;b&gt;x&lt;\/b&gt;/);
  assert.match(page, /Onion/);

  const boss = await User.findOne({ email: "boss@example.com" });
  const d = await Domain.create({ userId: boss._id, name: "acme.com", terms: ["acme"] });
  await Mention.create({
    userId: boss._id,
    domainId: d._id,
    source: "onion",
    sourceRef: "onion:0123456789abcdef",
    excerpt: "selling acme bank access today [onion address]",
    excerptHash: "h",
    matchedTerms: ["acme"],
    severity: "high",
  });
  const customer = await (await fetchWithCookies("/dark-web")).text();
  assert.match(customer, /selling acme bank access today/);
  assert.ok(!customer.includes(V3.slice(0, 56)), "no onion address on the customer page");
});

test("admin search needs 2 to 200 characters and escapes the pattern", async (t) => {
  const { fetchWithCookies, DarkwebPage } = await setup(t);
  await DarkwebPage.create({
    sourceUrl: "https://e.com/",
    pageUrl: "https://e.com/1",
    body: "a.c",
  });
  await DarkwebPage.create({
    sourceUrl: "https://e.com/",
    pageUrl: "https://e.com/2",
    body: "abc",
  });
  const short = await (await fetchWithCookies("/admin/search?q=a", html)).text();
  assert.match(short, /at least 2/i);
  const lit = await (await fetchWithCookies("/admin/search?q=a.c", html)).text();
  assert.match(lit, /https:\/\/e\.com\/1/);
  assert.doesNotMatch(lit, /https:\/\/e\.com\/2/);
  const long = await (await fetchWithCookies(`/admin/search?q=${"z".repeat(201)}`, html)).text();
  assert.match(long, /at most 200/i);
});

test("a non-admin gets 404 on every admin route, GET and POST", async (t) => {
  const { fetchWithCookies, post, DarkwebSource } = await setup(t, "w@example.com");
  const s = await DarkwebSource.findOne({ builtin: true });
  for (const p of ["/admin/sources", "/admin/search?q=acme"]) {
    assert.equal((await fetchWithCookies(p, html)).status, 404, p);
  }
  for (const p of [
    "/admin/sources",
    `/admin/sources/${s._id}/enable`,
    `/admin/sources/${s._id}/disable`,
    `/admin/sources/${s._id}/delete`,
  ]) {
    assert.equal((await post(p, { url: "https://example.com/" })).status, 404, p);
  }
  assert.equal(await DarkwebSource.countDocuments(), 1);
});

test("a POST with a foreign Origin is 403", async (t) => {
  const { post, DarkwebSource } = await setup(t);
  const res = await post(
    "/admin/sources",
    { url: "https://example.com/x" },
    { headers: { origin: "https://evil.example" } }
  );
  assert.equal(res.status, 403);
  assert.equal(await DarkwebSource.countDocuments({ kind: "web" }), 0);
});
