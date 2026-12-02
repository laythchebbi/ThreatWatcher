require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { snapshotDns } = require("../src/services/evidence/dns-snapshot");
const { fetchRdapRaw } = require("../src/services/evidence/rdap-raw");
const { makeInert, pageText } = require("../src/services/evidence/inert");
const custody = require("../src/services/evidence/custody");

const at = new Date("2026-11-29T17:00:00.000Z");
const nx = () => Promise.reject(Object.assign(new Error("nx"), { code: "ENODATA" }));

test("DNS snapshot keeps every record type and the error of the empty ones", async () => {
  const resolver = {
    getServers: () => ["192.0.2.53"],
    resolve4: async () => ["203.0.113.7"],
    resolve6: nx,
    resolveCname: nx,
    resolveMx: async () => [{ exchange: "mx.acme-c0rp.com", priority: 10 }],
    resolveNs: async () => ["ns2.example.net", "ns1.example.net"],
    resolveTxt: async () => [["v=spf1 ", "include:x -all"]],
    resolveCaa: async () => [{ critical: 0, issue: "letsencrypt.org" }],
    resolveSoa: async () => ({ nsname: "ns1.example.net", hostmaster: "h.example.net", serial: 7 }),
  };
  const snap = await snapshotDns("acme-c0rp.com", { resolver, now: () => at });
  assert.equal(snap.name, "acme-c0rp.com");
  assert.equal(snap.queriedAt, at.toISOString());
  assert.doesNotMatch(JSON.stringify(snap), /192\.0\.2\.53/); // internal resolver withheld
  assert.match(snap.resolver, /addresses withheld/);
  assert.deepEqual(snap.records.A, ["203.0.113.7"]);
  assert.deepEqual(snap.records.NS, ["ns1.example.net", "ns2.example.net"]);
  assert.deepEqual(snap.records.TXT, ["v=spf1 include:x -all"]);
  assert.equal(snap.records.SOA.serial, 7);
  assert.equal(snap.records.AAAA, undefined);
  assert.equal(snap.errors.AAAA, "ENODATA");
  assert.equal(snap.errors.CNAME, "ENODATA");
});

test("raw RDAP keeps the body and where it came from", async () => {
  const body = fs.readFileSync(path.join(__dirname, "fixtures/rdap-acme-c0rp.json"), "utf8");
  let took = 0;
  const buckets = { rdap: { take: async () => took++ } };
  const fetchImpl = async (url) => {
    assert.equal(url, "https://rdap.org/domain/acme-c0rp.com");
    const res = new Response(body, {
      status: 200,
      headers: { "content-type": "application/rdap+json" },
    });
    Object.defineProperty(res, "url", {
      value: "https://rdap.verisign.com/com/v1/domain/acme-c0rp.com",
    });
    return res;
  };
  const out = await fetchRdapRaw("acme-c0rp.com", { fetchImpl, buckets, now: () => at });
  assert.equal(took, 1);
  assert.equal(out.status, 200);
  assert.equal(out.finalUrl, "https://rdap.verisign.com/com/v1/domain/acme-c0rp.com");
  assert.deepEqual(out.body, JSON.parse(body));
  assert.equal(out.fetchedAt, at.toISOString());
});

test("raw RDAP reports failures instead of throwing", async () => {
  const buckets = { rdap: { take: async () => {} } };
  const notFound = await fetchRdapRaw("x.com", {
    fetchImpl: async () => new Response("{}", { status: 404 }),
    buckets,
  });
  assert.equal(notFound.status, 404);
  assert.equal(notFound.error, "http_404");
  const huge = await fetchRdapRaw("x.com", {
    fetchImpl: async () => new Response("x".repeat(2 * 1024 * 1024), { status: 200 }),
    buckets,
  });
  assert.equal(huge.error, "too_large");
  const down = await fetchRdapRaw("x.com", {
    fetchImpl: async () => {
      throw Object.assign(new Error("x"), { code: "ECONNRESET" });
    },
    buckets,
  });
  assert.equal(down.error, "ECONNRESET");
});

test("the inert copy cannot run code, load anything or navigate", () => {
  const html = `<html><head><base href="https://evil.test/"><meta http-equiv="refresh" content="0;url=https://evil.test">
    <link rel="stylesheet" href="https://evil.test/a.css"><script>alert(1)</script></head>
    <body onload="x()"><a href="https://evil.test/next" onclick="y()">Next</a>
    <a href="javascript:alert(2)">J</a>
    <form action="https://evil.test/steal"><input type="password" name="p"><button formaction="https://evil.test/b">Go</button></form>
    <iframe src="https://evil.test/f"></iframe><object data="x.swf"></object><embed src="x">
    <img src="https://evil.test/i.png" srcset="https://evil.test/i2.png 2x"><svg><script>z()</script></svg>
    <p style="color:red">Sign in to Acme</p></body></html>`;
  const out = makeInert(html, { sourceUrl: "https://acme-c0rp.com/", capturedAt: at });
  for (const bad of [
    /<script/i,
    /<iframe/i,
    /<object/i,
    /<embed/i,
    /<base/i,
    /<link/i,
    /http-equiv="refresh"/i,
    /\son[a-z]+=/i,
    /javascript:/i,
    /\shref=/i,
    /\saction=/i,
    /\sformaction=/i,
    /\ssrc=/i,
    /\ssrcset=/i,
  ])
    assert.doesNotMatch(out, bad);
  assert.match(out, /<meta http-equiv="Content-Security-Policy" content="default-src 'none';/);
  assert.match(out, /data-href="https:\/\/evil.test\/next"/);
  assert.match(out, /Sign in to Acme/);
  assert.match(out, /https:\/\/acme-c0rp\.com\//);
  assert.match(out, /2026-11-29T17:00:00Z/);
  // the CSP meta is the first thing in head, before any captured markup
  assert.ok(out.indexOf("Content-Security-Policy") < out.indexOf("Sign in"));
});

test("SVG animation cannot put a link back, and a frameset page still gets the banner", () => {
  const svg = makeInert(
    '<body><svg><a><animate attributeName="href" to="https://evil.example/x"/><set attributeName="href" to="https://evil.example/y"/><text>Go</text></a></svg></body>',
    { sourceUrl: "https://a.test/", capturedAt: at }
  );
  assert.doesNotMatch(svg, /<animate|<set|evil\.example/i);
  const frames = makeInert(
    '<html><frameset><frame src="https://evil.example/f"></frameset></html>',
    {
      sourceUrl: "https://a.test/",
      capturedAt: at,
    }
  );
  assert.match(frames, /Inert copy of https:\/\/a\.test\//);
  assert.doesNotMatch(frames, /evil\.example/);
});

test("page text is the title and the visible text", () => {
  const text = pageText(
    "<html><head><title> Acme  login </title><style>p{}</style></head><body><p>Sign  in</p><script>no()</script><div hidden>secret</div></body></html>"
  );
  assert.equal(text, "Title: Acme login\n\nSign in\n");
});

test("the custody log chains each line to the one before", () => {
  let entries = [];
  entries = custody.append(entries, {
    at,
    actor: "p@example.com",
    action: "package.requested",
    detail: "acme-c0rp.com",
  });
  entries = custody.append(entries, {
    at,
    actor: "system",
    action: "artifact.recorded",
    detail: "capture/page.warc sha256=ab\tcd\nef",
  });
  assert.equal(entries[0].prev, "0".repeat(64));
  assert.equal(entries[1].prev, entries[0].hash);
  assert.equal(entries[1].seq, 2);
  assert.doesNotMatch(entries[1].detail, /[\t\n]/);
  const text = custody.render(entries);
  assert.deepEqual(custody.verify(text), { ok: true, lines: 2 });
  const changed = text.replace("package.requested", "package.requestec");
  assert.deepEqual(custody.verify(changed), { ok: false, lines: 2, brokenAt: 1 });
  const dropped = text
    .split("\n")
    .filter((l) => !l.startsWith("1\t"))
    .join("\n");
  assert.equal(custody.verify(dropped).ok, false);
});
