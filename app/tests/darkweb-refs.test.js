require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  isOnionHost,
  redactOnion,
  itemRef,
  itemLink,
  mentionSourceFor,
} = require("../src/services/darkweb/refs");

const V3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

test("isOnionHost matches .onion hosts case-insensitively", () => {
  assert.equal(isOnionHost("abc.onion"), true);
  assert.equal(isOnionHost("ABC.ONION"), true);
  assert.equal(isOnionHost("example.com"), false);
  assert.equal(isOnionHost("onion.example.com"), false);
  assert.equal(isOnionHost(""), false);
  assert.equal(isOnionHost("x.onion."), true);
});

test("redactOnion replaces v3 and v2 hosts and keeps scheme and path", () => {
  assert.equal(redactOnion(`see http://${V3}.onion/x now`), "see http://[onion address]/x now");
  assert.equal(redactOnion("see http://abcdefghij234567.onion/a"), "see http://[onion address]/a");
  assert.equal(redactOnion("AbcdefghIJ234567.ONION"), "[onion address]");
});

test("redactOnion replaces subdomain labels and other .onion hosts", () => {
  assert.equal(redactOnion(`https://forum.${V3}.onion/t/1`), "https://[onion address]/t/1");
  assert.equal(redactOnion("go to market.onion today"), "go to [onion address] today");
});

test("redactOnion leaves other text alone and is null-safe", () => {
  assert.equal(
    redactOnion("nothing here, onion soup at example.com"),
    "nothing here, onion soup at example.com"
  );
  assert.equal(redactOnion(null), "");
  assert.equal(redactOnion(undefined), "");
});

test("itemRef follows the format for each kind", () => {
  assert.equal(
    itemRef({ sourceKind: "telegram", pageUrl: "https://t.me/acmeleaks/42" }),
    "https://t.me/acmeleaks/42"
  );
  assert.equal(
    itemRef({ sourceKind: "web", pageUrl: "https://example.com/post" }),
    "https://example.com/post"
  );
  assert.match(
    itemRef({ sourceKind: "ransomlook", group: "lockbit", title: "Acme Corp" }),
    /^ransomlook:lockbit:[0-9a-f]{16}$/
  );
  assert.match(
    itemRef({ sourceKind: "onion", pageUrl: `http://${V3}.onion/a` }),
    /^onion:[0-9a-f]{16}$/
  );
});

test("itemRef of a legacy page uses the onion form with no address", () => {
  const ref = itemRef({ pageUrl: "http://x.onion/a" });
  assert.match(ref, /^onion:[0-9a-f]{16}$/);
  assert.ok(!ref.includes(".onion"));
});

test("itemRef is stable for the same input", () => {
  const p = { sourceKind: "ransomlook", group: "g", title: "t" };
  assert.equal(itemRef(p), itemRef({ ...p }));
});

test("itemLink returns customer-safe links only", () => {
  assert.equal(
    itemLink({ sourceKind: "telegram", pageUrl: "https://t.me/acmeleaks/42" }),
    "https://t.me/acmeleaks/42"
  );
  assert.equal(
    itemLink({ sourceKind: "web", pageUrl: "https://example.com/post" }),
    "https://example.com/post"
  );
  assert.equal(
    itemLink({ sourceKind: "ransomlook", group: "lock bit", title: "x" }),
    "https://www.ransomlook.io/group/lock%20bit"
  );
  assert.equal(itemLink({ sourceKind: "onion", pageUrl: `http://${V3}.onion/a` }), null);
  assert.equal(itemLink({ pageUrl: "http://x.onion/a" }), null);
  assert.equal(itemLink({ sourceKind: "web", pageUrl: "http://forum.x.onion/a" }), null);
  assert.equal(itemLink({ sourceKind: "web", pageUrl: "not a url" }), null);
});

test("mentionSourceFor maps kinds and defaults to darkweb", () => {
  assert.equal(mentionSourceFor({ sourceKind: "ransomlook" }), "ransomware");
  assert.equal(mentionSourceFor({ sourceKind: "telegram" }), "telegram");
  assert.equal(mentionSourceFor({ sourceKind: "web" }), "web");
  assert.equal(mentionSourceFor({ sourceKind: "onion" }), "onion");
  assert.equal(mentionSourceFor({ pageUrl: "http://x.onion" }), "darkweb");
});

test("trailing-dot onion hosts are not a bypass", () => {
  assert.equal(itemLink({ sourceKind: "web", pageUrl: "http://x.onion./a" }), null);
  assert.ok(!itemRef({ sourceKind: "web", pageUrl: "http://x.onion./a" }).includes(".onion"));
});

test("itemLink drops credentials", () => {
  assert.equal(
    itemLink({ sourceKind: "web", pageUrl: "https://user:pw@example.com/a" }),
    "https://example.com/a"
  );
});

test("redactOnion leaves ordinary hosts that merely contain an onion label", () => {
  assert.equal(
    redactOnion("see example.onion.com and my.onion.org."),
    "see example.onion.com and my.onion.org."
  );
  assert.equal(redactOnion("it was at x.onion."), "it was at [onion address].");
});

// A real v3 address: 56 base32 characters, the last one always "d".
const ADDR = "pz5dzw6xqhwxqtudnfavs5bshlgw7vl5o2lrwbsxtnt5lyfskafmwjqd";
const V2 = "abcdefghij234567";

test("redactOnion catches defanged onion addresses", () => {
  for (const sep of ["[.]", "(.)", " ."]) {
    assert.equal(redactOnion(`at ${ADDR}${sep}onion/x`), "at [onion address]/x", sep);
    assert.equal(redactOnion(`at ${V2}${sep}onion today`), "at [onion address] today", sep);
  }
  assert.equal(redactOnion(`forum[.]${ADDR}[.]onion`), "[onion address]");
});

test("redactOnion catches Tor2web gateway hosts", () => {
  assert.equal(redactOnion(`https://${ADDR}.onion.ly/leaks`), "https://[onion address]/leaks");
  assert.equal(redactOnion(`see ${V2}.onion.ws, then`), "see [onion address], then");
  assert.equal(redactOnion(`${ADDR}[.]onion[.]pet`), "[onion address]");
});

test("redactOnion catches a bare v3 address and leaves other long tokens", () => {
  assert.equal(redactOnion(`mirror ${ADDR} is up`), "mirror [onion address] is up");
  assert.equal(redactOnion(ADDR.toUpperCase()), "[onion address]");
  const hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
  const words = "internationalization characterization";
  assert.equal(redactOnion(hex), hex);
  assert.equal(redactOnion(words), words);
  // 56 base32 characters that cannot be a v3 address (it would end in "d").
  assert.equal(redactOnion(V3), V3);
});

test("redactOnion stays fast on long label runs", () => {
  const started = Date.now();
  redactOnion("a.".repeat(500_000));
  redactOnion("a[.]".repeat(250_000));
  assert.ok(Date.now() - started < 2000, "linear scan");
});

test("isOnionHost also flags gateway hosts", () => {
  assert.equal(isOnionHost(`${ADDR}.onion.ly`), true);
  assert.equal(isOnionHost(`www.${V2}.onion.to`), true);
  assert.equal(isOnionHost("example.onion.com"), false);
  assert.equal(isOnionHost("onion.ly"), false);
});

test("a gateway or clearnet URL that carries an onion address gets no ref or link", () => {
  const urls = [
    `https://${ADDR}.onion.ly/x`,
    `https://dir.example/site/${ADDR}.onion`,
    `https://dir.example/go?to=${ADDR}[.]onion`,
    `https://dir.example/raw/${ADDR}`,
  ];
  for (const sourceKind of ["web", "telegram"]) {
    for (const pageUrl of urls) {
      assert.match(itemRef({ sourceKind, pageUrl }), /^onion:[0-9a-f]{16}$/, pageUrl);
      assert.equal(itemLink({ sourceKind, pageUrl }), null, pageUrl);
    }
  }
});

test("itemRef never contains an onion address", () => {
  for (const sourceKind of ["web", "telegram", "onion", undefined]) {
    const ref = itemRef({ sourceKind, pageUrl: `http://forum.${V3}.onion/a` });
    assert.match(ref, /^onion:[0-9a-f]{16}$/);
  }
});
