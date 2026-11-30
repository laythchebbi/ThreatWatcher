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

test("redactOnion only redacts hosts whose last label is onion", () => {
  assert.equal(
    redactOnion("see example.onion.com and my.onion.org."),
    "see example.onion.com and my.onion.org."
  );
  assert.equal(redactOnion("it was at x.onion."), "it was at [onion address].");
});

test("itemRef never contains an onion address", () => {
  for (const sourceKind of ["web", "telegram", "onion", undefined]) {
    const ref = itemRef({ sourceKind, pageUrl: `http://forum.${V3}.onion/a` });
    assert.match(ref, /^onion:[0-9a-f]{16}$/);
  }
});
