require("./helpers/env");
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createApp } = require("../src/app");

const FONTS = path.join(__dirname, "../src/public/fonts");
let server;
let base;
before(() => {
  server = createApp().listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

test("every @font-face url is a vendored woff2 served as font/woff2", async () => {
  const css = fs.readFileSync(path.join(__dirname, "../src/public/css/styles.css"), "utf8");
  const urls = [...css.matchAll(/url\("?(\/static\/fonts\/[^")]+\.woff2)"?\)/g)].map((m) => m[1]);
  assert.equal(urls.length, 8);
  for (const u of urls) {
    const res = await fetch(base + u);
    assert.equal(res.status, 200, u);
    assert.match(res.headers.get("content-type") || "", /font\/woff2/, u);
  }
});

test("each vendored family ships its licence", () => {
  for (const f of [
    "LICENSE-chakra-petch.txt",
    "LICENSE-jetbrains-mono.txt",
    "LICENSE-ibm-plex-sans.txt",
  ])
    assert.ok(fs.existsSync(path.join(FONTS, f)), f);
});
