require("./helpers/env");
const { test, beforeEach } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { startApp } = require("./helpers/http");
const mailer = require("../src/lib/mailer");
const { rateLimit } = require("../src/middleware/rate-limit");

const PW = "correct horse battery";

beforeEach(() => {
  mailer._reset();
  rateLimit._reset();
});

async function setup(t) {
  const models = await withDb(t);
  const app = await startApp(t);
  await app.post("/signup", { email: "w@example.com", password: PW });
  await models.User.updateOne({ email: "w@example.com" }, { emailVerifiedAt: new Date() });
  const user = await models.User.findOne({ email: "w@example.com" });
  const domain = await models.Domain.create({ userId: user._id, name: "acme-corp.com" });
  const other = await models.User.create({ email: "o@example.com", passwordHash: "x" });
  const otherDomain = await models.Domain.create({ userId: other._id, name: "other.example" });
  /** @param {object} over */
  const mention = (over) =>
    models.Mention.create({
      userId: user._id,
      domainId: domain._id,
      excerptHash: String(Math.random()),
      matchedTerms: ["acme bank"],
      severity: "high",
      ...over,
    });
  return { ...models, ...app, user, domain, other, otherDomain, mention };
}

test("another user's mention never appears", async (t) => {
  const { fetchWithCookies, Mention, other, otherDomain } = await setup(t);
  await Mention.create({
    userId: other._id,
    domainId: otherDomain._id,
    source: "telegram",
    sourceRef: "https://t.me/x/1",
    excerpt: "secret other customer text",
    excerptHash: "z",
    matchedTerms: ["other"],
  });
  const html = await (await fetchWithCookies("/dark-web")).text();
  assert.doesNotMatch(html, /secret other customer text/);
  assert.doesNotMatch(html, /other\.example/);
});

test("q finds an own mention by excerpt and ignores stored pages", async (t) => {
  const { fetchWithCookies, mention, DarkwebPage } = await setup(t);
  await mention({
    source: "web",
    sourceRef: "https://paste.example/p1",
    link: "https://paste.example/p1",
    excerpt: "dump with Zebrafish credentials",
  });
  await DarkwebPage.create({
    sourceUrl: "http://s.onion",
    pageUrl: "http://s.onion/x",
    title: "Quokka page",
    body: "quokka body text",
    crawledAt: new Date(),
  });
  const hit = await (await fetchWithCookies("/dark-web?q=zebrafish")).text();
  assert.match(hit, /Zebrafish credentials/);
  const miss = await (await fetchWithCookies("/dark-web?q=quokka")).text();
  assert.doesNotMatch(miss, /Quokka page|quokka body/);
  assert.doesNotMatch(miss, /Zebrafish/);
  const byTerm = await (await fetchWithCookies("/dark-web?q=ACME%20BANK")).text();
  assert.match(byTerm, /Zebrafish credentials/, "matches matchedTerms case-insensitively");
  const regex = await (await fetchWithCookies("/dark-web?q=.*")).text();
  assert.doesNotMatch(regex, /Zebrafish/, "query is literal");
  assert.equal((await fetchWithCookies("/dark-web?q=a")).status, 200);
});

test("source filter keeps one source and ignores unknown values", async (t) => {
  const { fetchWithCookies, mention } = await setup(t);
  await mention({
    source: "telegram",
    sourceRef: "https://t.me/acmeleaks/42",
    link: "https://t.me/acmeleaks/42",
    excerpt: "telegram leak line",
  });
  await mention({
    source: "web",
    sourceRef: "https://paste.example/p1",
    link: "https://paste.example/p1",
    excerpt: "web leak line",
  });
  const tg = await (await fetchWithCookies("/dark-web?source=telegram")).text();
  assert.match(tg, /telegram leak line/);
  assert.doesNotMatch(tg, /web leak line/);
  const bad = await (await fetchWithCookies("/dark-web?source=bogus")).text();
  assert.match(bad, /telegram leak line/);
  assert.match(bad, /web leak line/);
});

test("the page never prints an onion address, and legacy rows say Onion source", async (t) => {
  const { fetchWithCookies, mention, DarkwebPage, DarkwebSource } = await setup(t);
  await DarkwebPage.create({
    sourceUrl: "http://abcdefghij234567.onion",
    pageUrl: "http://abcdefghij234567.onion/x",
    title: "t",
    body: "b",
    crawledAt: new Date(),
  });
  await DarkwebSource.create({ url: "http://abcdefghij234567.onion", kind: "onion" });
  await mention({
    source: "darkweb",
    sourceRef: "darkweb:http://abcdefghij234567.onion/a",
    excerpt: "legacy row excerpt",
  });
  await mention({
    source: "onion",
    sourceRef: "onion:0123456789abcdef",
    link: "http://abcdefghij234567.onion/a",
    excerpt: "new onion row",
  });
  const html = await (await fetchWithCookies("/dark-web")).text();
  assert.doesNotMatch(html, /\.onion/i);
  assert.doesNotMatch(html, /abcdefghij234567/);
  assert.doesNotMatch(html, /0123456789abcdef/, "sourceRef is never printed");
  assert.match(html, /Onion source/);
  assert.doesNotMatch(html, /href="http:\/\/abcdefghij/);
});

test("gateway, defanged and in-path onion addresses never reach the page", async (t) => {
  const { fetchWithCookies, mention } = await setup(t);
  const addr = "pz5dzw6xqhwxqtudnfavs5bshlgw7vl5o2lrwbsxtnt5lyfskafmwjqd";
  await mention({
    source: "web",
    sourceRef: "https://gw.example/1",
    link: `https://${addr}.onion.ly/leaks`,
    excerpt: "gateway row",
  });
  await mention({
    source: "web",
    sourceRef: "https://dir.example/2",
    link: `https://dir.example/site/${addr}.onion`,
    excerpt: "path row",
  });
  await mention({
    source: "telegram",
    sourceRef: "https://t.me/acmeleaks/7",
    link: "https://t.me/acmeleaks/7",
    excerpt: `defanged row at ${addr}[.]onion now`,
  });
  const html = await (await fetchWithCookies("/dark-web")).text();
  assert.match(html, /gateway row/);
  assert.match(html, /path row/);
  assert.match(html, /defanged row at \[onion address\] now/);
  assert.ok(!html.includes(addr), "no address in excerpt or link");
  assert.doesNotMatch(html, /onion\.ly/);
});

test("a Telegram row links the exact post", async (t) => {
  const { fetchWithCookies, mention } = await setup(t);
  await mention({
    source: "telegram",
    sourceRef: "https://t.me/acmeleaks/42",
    link: "https://t.me/acmeleaks/42",
    excerpt: "tg",
  });
  const html = await (await fetchWithCookies("/dark-web")).text();
  assert.match(html, /<a [^>]*href="https:\/\/t\.me\/acmeleaks\/42"[^>]*>/, "link present");
  assert.match(html, /rel="noopener noreferrer"/);
  assert.match(html, /target="_blank"/);
});

test("credit line shows only with a ransomware mention", async (t) => {
  const { fetchWithCookies, mention } = await setup(t);
  const without = await (await fetchWithCookies("/dark-web")).text();
  assert.doesNotMatch(without, /RansomLook/);
  await mention({
    source: "ransomware",
    sourceRef: "ransomlook:grp:0123456789abcdef",
    link: "https://www.ransomlook.io/group/grp",
    excerpt: "victim list",
  });
  const withIt = await (await fetchWithCookies("/dark-web")).text();
  assert.match(withIt, /Ransomware leak-site data from RansomLook \(CC BY 4\.0\)/);
  assert.match(withIt, /href="https:\/\/www\.ransomlook\.io\/group\/grp"/);
  assert.match(withIt, /href="https:\/\/www\.ransomlook\.io\/?"/);
});

test("coverage line counts enabled sources by kind with no urls", async (t) => {
  const { fetchWithCookies, DarkwebSource } = await setup(t);
  await DarkwebSource.create({ url: "https://www.ransomlook.io", kind: "ransomlook" });
  await DarkwebSource.create({ url: "https://t.me/s/one", kind: "telegram" });
  await DarkwebSource.create({ url: "https://t.me/s/two", kind: "telegram" });
  await DarkwebSource.create({ url: "https://t.me/s/off", kind: "telegram", enabled: false });
  await DarkwebSource.create({ url: "https://paste.example/", kind: "web" });
  // Legacy kinds have no reader, so they are never read and never counted.
  await DarkwebSource.create({ url: "http://abcdefghij234567.onion/f", kind: "forum" });
  await DarkwebSource.create({ url: "http://abcdefghij234567.onion/o", kind: "other" });
  const html = await (await fetchWithCookies("/dark-web")).text();
  assert.match(html, /Watching 4 sources/);
  assert.match(html, /1 ransomware leak-site feed,/);
  assert.doesNotMatch(html, /onion page/);
  assert.match(html, /2 Telegram channels/);
  assert.match(html, /1 web page/);
  assert.doesNotMatch(html, /t\.me\/s\/one|paste\.example/);
});
