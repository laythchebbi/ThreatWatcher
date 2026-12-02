require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createApp } = require("../src/app");

test("GET /health is 200 and unknown routes are 404 json", async () => {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const ok = await fetch(`${base}/health`);
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { ok: true });
    const nf = await fetch(`${base}/nope`, { headers: { accept: "application/json" } });
    assert.equal(nf.status, 404);
    assert.equal((await nf.json()).error, "not_found");
  } finally {
    server.close();
  }
});

// Under Referrer-Policy: no-referrer, browsers send `Origin: null` on same-origin form
// POSTs (Fetch spec), and the origin check rejects every form. Keep a policy that
// sends our own origin back to us.
test("Referrer-Policy lets browsers send our origin on form posts", async () => {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const res = await fetch(`${base}/health`);
    assert.equal(res.headers.get("referrer-policy"), "same-origin");
  } finally {
    server.close();
  }
});

test("CSP allows fonts from self only and pages load no Google Fonts", async () => {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const res = await fetch(`${base}/login`);
    const csp = res.headers.get("content-security-policy") || "";
    assert.match(csp, /font-src 'self'(;|$)/);
    assert.doesNotMatch(csp, /googleapis|gstatic/);
    assert.doesNotMatch(await res.text(), /fonts\.googleapis\.com/);
  } finally {
    server.close();
  }
});

test("pages carry the radar emblem favicon and the wordmark, not the old shield", async () => {
  const server = createApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const html = await (await fetch(`${base}/login`)).text();
    assert.match(html, /rel="icon" href="\/static\/img\/emblem\.svg"/);
    assert.match(html, /THREAT WATCHER/);
    assert.doesNotMatch(html, /M13 2 3 5v8/, "old shield path is gone");
    const svg = await fetch(`${base}/static/img/emblem.svg`);
    assert.equal(svg.status, 200);
    assert.match(svg.headers.get("content-type") || "", /image\/svg\+xml/);
  } finally {
    server.close();
  }
});
