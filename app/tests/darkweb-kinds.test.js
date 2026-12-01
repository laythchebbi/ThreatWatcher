require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { withDb } = require("./helpers/db");
const { detectKind, PRIVATE_CHANNEL, NEED_HTTPS } = require("../src/services/darkweb/kinds");

const V3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

test("telegram links normalise to the public preview url", () => {
  const want = { kind: "telegram", channel: "acmeleaks", url: "https://t.me/s/acmeleaks" };
  assert.deepEqual(detectKind("  https://T.me/AcmeLeaks/123 "), want);
  assert.deepEqual(detectKind("t.me/s/acmeleaks?before=10"), want);
  assert.deepEqual(detectKind("https://t.me/acmeleaks"), want);
});

test("private telegram links are refused", () => {
  const msg =
    "Private channels need a signed-in Telegram account, which this version does not use.";
  assert.equal(PRIVATE_CHANNEL, msg);
  assert.deepEqual(detectKind("https://t.me/+abc"), { error: msg });
  assert.deepEqual(detectKind("https://t.me/joinchat/abc"), { error: msg });
});

test("clearnet http, ip hosts, bad channel names and non-urls are refused", () => {
  const msg = "Use an https:// link, a public t.me channel or an .onion address.";
  assert.equal(NEED_HTTPS, msg);
  for (const input of [
    "http://forum.example.com/",
    "https://10.0.0.1/",
    "https://[::1]/x",
    "not a url",
    "",
    "https://t.me/ab",
    "https://t.me/bad-name!",
    "ftp://example.com/",
  ]) {
    assert.deepEqual(detectKind(input), { error: msg }, input);
  }
});

test("onion links keep their scheme, http included", () => {
  const http = detectKind(`http://${V3}.onion/leaks`);
  assert.deepEqual(http, { kind: "onion", url: `http://${V3}.onion/leaks` });
  const https = detectKind(`https://${V3}.onion/a#frag`);
  assert.deepEqual(https, { kind: "onion", url: `https://${V3}.onion/a` });
});

test("Tor2web gateway hosts are refused, not stored as web", () => {
  for (const input of [`https://${V3}.onion.ly/leaks`, "https://abcdefghij234567.onion.ws/"]) {
    assert.deepEqual(detectKind(input), { error: NEED_HTTPS }, input);
  }
});

test("web links drop the hash", () => {
  assert.deepEqual(detectKind("https://forum.example.com/t/1#x"), {
    kind: "web",
    url: "https://forum.example.com/t/1",
  });
});

test("a ransomware mention with a link saves", async (t) => {
  const { Mention } = await withDb(t);
  const id = new (require("mongoose").Types.ObjectId)();
  const m = await Mention.create({
    userId: id,
    domainId: id,
    source: "ransomware",
    sourceRef: "ransomlook:g:abc",
    excerptHash: "h",
    link: "https://www.ransomlook.io/group/g",
  });
  assert.equal(m.link, "https://www.ransomlook.io/group/g");
});

test("user:password@ is stripped from web and onion links before they are stored", () => {
  assert.deepEqual(detectKind("https://bob:secret@example.com/a?b=1"), {
    kind: "web",
    url: "https://example.com/a?b=1",
  });
  const onion = `http://admin:pw@${V3.slice(0, 56)}.onion/x`;
  const got = detectKind(onion);
  assert.equal(got.kind, "onion");
  assert.equal(got.url, `http://${V3.slice(0, 56)}.onion/x`);
});
