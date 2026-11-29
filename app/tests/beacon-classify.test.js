require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  sourceHost,
  classify,
  normaliseAllowed,
  defaultAllowed,
} = require("../src/services/beacon/classify");
const { snippets } = require("../src/services/beacon/snippets");
const { windowCounter, distinctCounter } = require("../src/services/beacon/limits");

test("sourceHost prefers Origin, falls back to Referer, ignores null and junk", () => {
  assert.equal(
    sourceHost({ origin: "https://Evil.Example.", referer: "https://a.b/" }),
    "evil.example"
  );
  assert.equal(
    sourceHost({ origin: "null", referer: "https://login.acme.com:8443/x?y=1" }),
    "login.acme.com"
  );
  assert.equal(sourceHost({ referer: "https://xn--acm-bla.com/" }), "xn--acm-bla.com");
  assert.equal(sourceHost({}), null);
  assert.equal(sourceHost({ referer: "" }), null);
  assert.equal(sourceHost({ referer: "not a url" }), "");
  assert.equal(sourceHost({ referer: "file:///Users/x/login.html" }), null);
  assert.equal(sourceHost({ referer: ["https://a.example/", "https://b.example/"] }), "a.example");
});

test("classify sorts hosts into allowed, local, benign, foreign, none and invalid", () => {
  const allowed = ["acme.com", "*.acme.com", "partner-sso.net"];
  assert.equal(classify("acme.com", allowed), "allowed");
  assert.equal(classify("login.acme.com", allowed), "allowed");
  assert.equal(classify("a.b.acme.com", allowed), "allowed");
  assert.equal(classify("partner-sso.net", allowed), "allowed");
  assert.equal(classify("x.partner-sso.net", allowed), "foreign");
  assert.equal(classify("evilacme.com", allowed), "foreign");
  assert.equal(classify("acme.com.evil.io", allowed), "foreign");
  assert.equal(classify("203.0.113.7", allowed), "foreign");
  for (const h of [
    "localhost",
    "app.localhost",
    "dev.local",
    "site.test",
    "127.0.0.1",
    "10.1.2.3",
    "192.168.0.4",
    "172.20.1.1",
    "169.254.1.1",
    "[::1]",
    "::1",
  ])
    assert.equal(classify(h, allowed), "local", h);
  for (const h of [
    "acme-com.translate.goog",
    "webcache.googleusercontent.com",
    "web.archive.org",
    "archive.ph",
  ])
    assert.equal(classify(h, allowed), "benign", h);
  assert.equal(classify(null, allowed), "none");
  assert.equal(classify("", allowed), "invalid");
  assert.equal(classify("bad_host!.com", allowed), "invalid");
  assert.equal(classify("a".repeat(254), allowed), "invalid");
});

test("normaliseAllowed lowercases, converts IDN, dedupes and refuses bad entries", () => {
  const ok = normaliseAllowed(" Login.Acme.com \n*.acme.com\n\nacme.com\nacme.com\nbücher.de");
  assert.deepEqual(ok, {
    ok: true,
    hosts: ["login.acme.com", "*.acme.com", "acme.com", "xn--bcher-kva.de"],
  });
  const bad = normaliseAllowed("acme.com\nhttps://x.com/");
  assert.equal(bad.ok, false);
  assert.match(bad.message, /https:\/\/x\.com\//);
  assert.equal(normaliseAllowed("*.*.acme.com").ok, false);
  assert.equal(normaliseAllowed("*").ok, false);
  assert.equal(normaliseAllowed("com").ok, false);
  assert.equal(normaliseAllowed("").ok, false);
  const many = Array.from({ length: 51 }, (_, i) => `h${i}.acme.com`).join("\n");
  assert.match(normaliseAllowed(many).message, /50/);
  assert.deepEqual(defaultAllowed("acme.com"), ["acme.com", "*.acme.com"]);
});

test("snippets carry the token, the base URL and referrerpolicy=origin", () => {
  const s = snippets("https://tw.example.com/", "A".repeat(32));
  const t = "https://tw.example.com/s/" + "A".repeat(32);
  assert.equal(
    s.img,
    `<img src="${t}.gif" alt="" width="1" height="1" referrerpolicy="origin" aria-hidden="true">`
  );
  assert.equal(s.link, `<link rel="stylesheet" href="${t}.css" referrerpolicy="origin">`);
  assert.equal(s.css, `@import url("${t}.css");`);
});

test("windowCounter allows max per window, resets, and sweeps expired keys", () => {
  let now = 0;
  const c = windowCounter({ windowMs: 1000, max: 2, now: () => now, sweepAt: 3 });
  assert.equal(c.hit("a"), true);
  assert.equal(c.hit("a"), true);
  assert.equal(c.hit("a"), false);
  assert.equal(c.hit("b"), true);
  now = 1000;
  assert.equal(c.hit("a"), true);
  c.hit("c");
  c.hit("d");
  assert.ok(c.size() <= 3, `size ${c.size()}`);
});

test("distinctCounter counts distinct values per key per window", () => {
  let now = 0;
  const d = distinctCounter({ windowMs: 1000, max: 2, now: () => now });
  assert.equal(d.add("ip", "a.com"), true);
  assert.equal(d.add("ip", "a.com"), true);
  assert.equal(d.add("ip", "b.com"), true);
  assert.equal(d.add("ip", "c.com"), false);
  assert.equal(d.add("ip", "a.com"), true);
  now = 1000;
  assert.equal(d.add("ip", "c.com"), true);
});
