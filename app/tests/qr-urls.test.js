const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  urlsFromPayload,
  acceptPayload,
  addSkip,
  newResult,
  MAX_URLS,
  MAX_PAYLOADS,
} = require("../src/services/qr/urls");

const src = { kind: "image", where: "attachment 1 (a.png)" };

test("urlsFromPayload: http and https tokens anywhere in the text", () => {
  assert.deepEqual(urlsFromPayload("https://evil.example/login?x=1"), [
    "https://evil.example/login?x=1",
  ]);
  assert.deepEqual(urlsFromPayload("Go to http://a.example/p and https://b.example."), [
    "http://a.example/p",
    "https://b.example/",
  ]);
  assert.deepEqual(urlsFromPayload("MEBKM:TITLE:Pay;URL:https://pay.example/now;;"), [
    "https://pay.example/now",
  ]);
  assert.deepEqual(urlsFromPayload("HTTPS://UPPER.EXAMPLE/Path"), ["https://upper.example/Path"]);
});

test("urlsFromPayload: www. and a lone host get http://", () => {
  assert.deepEqual(urlsFromPayload("visit www.evil.example/x today"), [
    "http://www.evil.example/x",
  ]);
  assert.deepEqual(urlsFromPayload("  evil.example/login  "), ["http://evil.example/login"]);
  assert.deepEqual(urlsFromPayload("evil.example"), ["http://evil.example/"]);
});

test("urlsFromPayload: other schemes and plain text give no URL", () => {
  for (const t of [
    "javascript:alert(1)",
    "data:text/html,<script>x</script>",
    "tel:+15550100",
    "mailto:a@b.example",
    "Call 555-0100 to confirm",
    "WIFI:S:office;T:WPA;P:secret;;",
    "",
  ]) {
    assert.deepEqual(urlsFromPayload(t), [], t);
  }
});

test("urlsFromPayload: trims trailing punctuation, keeps balanced parentheses", () => {
  assert.deepEqual(urlsFromPayload("(see https://a.example/x)."), ["https://a.example/x"]);
  assert.deepEqual(urlsFromPayload("https://en.example/wiki/A_(b)"), [
    "https://en.example/wiki/A_(b)",
  ]);
  assert.deepEqual(urlsFromPayload('"https://a.example/q?x=1",'), ["https://a.example/q?x=1"]);
});

test("urlsFromPayload: control and zero-width characters do not hide a URL", () => {
  assert.deepEqual(urlsFromPayload("https://a.exa\u200bmple/x"), ["https://a.example/x"]);
  assert.deepEqual(urlsFromPayload("x\u0000https://b.example/y"), ["https://b.example/y"]);
});

test("urlsFromPayload: refuses URLs over 2 048 characters and hostless ones", () => {
  assert.deepEqual(urlsFromPayload(`https://a.example/${"x".repeat(2100)}`), []);
  assert.deepEqual(urlsFromPayload("https://"), []);
  assert.deepEqual(urlsFromPayload("http://:80/"), []);
});

test("acceptPayload: dedupes URLs and merges their sources", () => {
  const r = newResult();
  acceptPayload(r, "https://a.example/x", src);
  acceptPayload(r, "https://a.example/x", { kind: "pdf", where: "attachment 2 (b.pdf) page 1" });
  acceptPayload(r, "https://a.example/x", src);
  assert.equal(r.urls.length, 1);
  assert.deepEqual(r.urls[0].sources, [src, { kind: "pdf", where: "attachment 2 (b.pdf) page 1" }]);
  assert.equal(r.payloads.length, 2);
});

test("acceptPayload: keeps a non-URL payload", () => {
  const r = newResult();
  acceptPayload(r, "Call 555-0100", src);
  assert.deepEqual(r.urls, []);
  assert.deepEqual(r.payloads, [{ text: "Call 555-0100", ...src }]);
});

test("acceptPayload: caps URLs and payloads per message", () => {
  const r = newResult();
  for (let i = 0; i < 200; i++) acceptPayload(r, `https://h${i}.example/`, src);
  assert.equal(r.urls.length, MAX_URLS);
  assert.equal(r.payloads.length, MAX_PAYLOADS);
});

test("acceptPayload and addSkip: clean the labels coming back from the worker", () => {
  const r = newResult();
  acceptPayload(r, 42, { kind: "nonsense", where: `a\u0007b${"y".repeat(500)}` });
  assert.equal(r.payloads[0].text, "42");
  assert.equal(r.payloads[0].kind, "image");
  assert.ok(!r.payloads[0].where.includes(String.fromCharCode(7)));
  assert.ok(r.payloads[0].where.length <= 200);
  addSkip(r, "attachment 1 (x.png)", "image_too_large");
  addSkip(r, "attachment 1 (x.png)", "image_too_large");
  assert.deepEqual(r.skipped, [{ where: "attachment 1 (x.png)", reason: "image_too_large" }]);
});
