require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { fetchGuarded } = require("../src/services/watch/http");

const publicResolver = {
  resolve4: async () => ["20.190.151.68"],
  resolve6: async () => Promise.reject(new Error("ENODATA")),
};

test("fetchGuarded returns status and body through the pinned dispatcher", async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response('{"issuer":"x"}', { status: 200 });
  };
  const res = await fetchGuarded("https://login.example.test/a/b", {
    fetchImpl,
    resolver: publicResolver,
    accept: "application/json",
  });
  assert.equal(res.status, 200);
  assert.equal(res.text, '{"issuer":"x"}');
  assert.equal(res.error, undefined);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.redirect, "manual");
  assert.equal(calls[0].init.headers.Accept, "application/json");
  assert.equal(calls[0].init.pinnedIp, "20.190.151.68");
  assert.ok(calls[0].init.dispatcher, "a pinned dispatcher is attached");
});

test("fetchGuarded refuses a host that resolves to a private address", async () => {
  let called = false;
  const res = await fetchGuarded("https://login.example.test/x", {
    fetchImpl: async () => {
      called = true;
      return new Response("", { status: 200 });
    },
    resolver: { resolve4: async () => ["10.0.0.5"], resolve6: async () => [] },
  });
  assert.equal(res.error, "private_target");
  assert.equal(res.status, null);
  assert.equal(called, false);
});

test("fetchGuarded does not follow redirects", async () => {
  const urls = [];
  const res = await fetchGuarded("https://login.example.test/x", {
    fetchImpl: async (url) => {
      urls.push(String(url));
      return new Response("", { status: 302, headers: { location: "http://127.0.0.1/" } });
    },
    resolver: publicResolver,
  });
  assert.equal(res.status, 302);
  assert.deepEqual(urls, ["https://login.example.test/x"]);
});

test("fetchGuarded reports a thrown fetch as an error", async () => {
  const res = await fetchGuarded("https://login.example.test/x", {
    fetchImpl: async () => {
      throw Object.assign(new Error("reset"), { code: "ECONNRESET" });
    },
    resolver: publicResolver,
  });
  assert.equal(res.status, null);
  assert.equal(res.error, "ECONNRESET");
});

test("fetchGuarded refuses non-https schemes", async () => {
  const res = await fetchGuarded("file:///etc/passwd", {
    fetchImpl: async () => new Response("", { status: 200 }),
    resolver: publicResolver,
  });
  assert.equal(res.error, "bad_scheme");
});

test("fetchGuarded honours bodyCap and userAgent, and keeps the defaults otherwise", async () => {
  const seen = [];
  const fetchImpl = async (_url, init) => {
    seen.push(init.headers["User-Agent"]);
    return new Response("x".repeat(1000), { status: 200 });
  };
  const capped = await fetchGuarded("https://login.example.test/a", {
    fetchImpl,
    resolver: publicResolver,
    bodyCap: 100,
    userAgent: "Custom/1",
  });
  assert.equal(capped.text.length, 100);
  const plain = await fetchGuarded("https://login.example.test/a", {
    fetchImpl,
    resolver: publicResolver,
  });
  assert.equal(plain.text.length, 1000);
  assert.equal(seen[0], "Custom/1");
  assert.match(seen[1], /^ThreatWatcher\/2 \(\+https:/);
});
