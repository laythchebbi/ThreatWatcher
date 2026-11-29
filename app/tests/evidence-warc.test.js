require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const warc = require("../src/services/evidence/warc");

/** Split a WARC file into { headers, block } records using Content-Length. */
function parse(buf) {
  const out = [];
  let p = 0;
  while (p < buf.length) {
    const headEnd = buf.indexOf("\r\n\r\n", p);
    const lines = buf.subarray(p, headEnd).toString("utf8").split("\r\n");
    assert.equal(lines[0], "WARC/1.1");
    const headers = Object.fromEntries(
      lines.slice(1).map((l) => [l.slice(0, l.indexOf(":")), l.slice(l.indexOf(":") + 2)])
    );
    const len = Number(headers["Content-Length"]);
    const block = buf.subarray(headEnd + 4, headEnd + 4 + len);
    assert.equal(buf.subarray(headEnd + 4 + len, headEnd + 8 + len).toString(), "\r\n\r\n");
    out.push({ headers, block });
    p = headEnd + 8 + len;
  }
  return out;
}

test("base32 digests follow the WARC convention", () => {
  const d = warc.digest(Buffer.from("abc"));
  assert.match(d, /^sha256:[A-Z2-7]+$/);
  // RFC 4648 test vector: "foobar" → MZXW6YTBOI
  assert.equal(warc.base32(Buffer.from("foobar")), "MZXW6YTBOI");
});

test("a capture becomes warcinfo, then request, response and metadata per hop", () => {
  const body = Buffer.from("<html><title>x</title></html>");
  const capture = {
    startedAt: new Date("2026-11-29T17:00:00.000Z"),
    exchanges: [
      {
        url: "http://acme-c0rp.com/",
        ip: "203.0.113.7",
        startedAt: new Date("2026-11-29T17:00:01.000Z"),
        request: Buffer.from("GET / HTTP/1.1\r\nHost: acme-c0rp.com\r\n\r\n"),
        response: Buffer.from("HTTP/1.1 301 Moved\r\nLocation: https://acme-c0rp.com/\r\n\r\n"),
        body: Buffer.alloc(0),
      },
      {
        url: "https://acme-c0rp.com/",
        ip: "203.0.113.7",
        startedAt: new Date("2026-11-29T17:00:02.000Z"),
        request: Buffer.from("GET / HTTP/1.1\r\nHost: acme-c0rp.com\r\n\r\n"),
        response: Buffer.concat([
          Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 29\r\n\r\n"),
          body,
        ]),
        body,
        truncated: "length",
        tls: { protocol: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256", peerSha256: "AB:CD" },
      },
    ],
  };
  const records = parse(warc.fromCapture(capture, { software: "Threat Watcher 2" }));
  assert.deepEqual(
    records.map((r) => r.headers["WARC-Type"]),
    ["warcinfo", "request", "response", "request", "response", "metadata"]
  );
  for (const r of records) {
    assert.match(r.headers["WARC-Record-ID"], /^<urn:uuid:[0-9a-f-]{36}>$/);
    assert.equal(
      r.headers["WARC-Block-Digest"],
      `sha256:${warc.base32(crypto.createHash("sha256").update(r.block).digest())}`
    );
  }
  const [info, req1, res1, , res2, meta] = records;
  assert.match(info.block.toString(), /software: Threat Watcher 2/);
  assert.equal(info.headers["Content-Type"], "application/warc-fields");
  assert.equal(req1.headers["Content-Type"], "application/http;msgtype=request");
  assert.equal(res1.headers["Content-Type"], "application/http;msgtype=response");
  assert.equal(req1.headers["WARC-Concurrent-To"], res1.headers["WARC-Record-ID"]);
  assert.equal(res1.headers["WARC-Target-URI"], "http://acme-c0rp.com/");
  assert.equal(res1.headers["WARC-IP-Address"], "203.0.113.7");
  assert.equal(res1.headers["WARC-Date"], "2026-11-29T17:00:01.000Z");
  assert.equal(res1.headers["WARC-Warcinfo-ID"], info.headers["WARC-Record-ID"]);
  // a cut record gets no payload digest; a whole one does
  assert.equal(res2.headers["WARC-Payload-Digest"], undefined);
  assert.equal(res2.headers["WARC-Truncated"], "length");
  assert.equal(res1.headers["WARC-Payload-Digest"], warc.digest(Buffer.alloc(0)));
  assert.equal(res1.headers["WARC-Truncated"], undefined);
  assert.equal(meta.headers["WARC-Concurrent-To"], res2.headers["WARC-Record-ID"]);
  assert.match(meta.block.toString(), /tls-protocol: TLSv1.3/);
});

test("header values cannot inject lines", () => {
  const buf = warc.record({
    type: "resource",
    date: new Date(0),
    targetUri: "http://x/\r\nWARC-Type: evil",
    contentType: "text/plain",
    block: Buffer.from("x"),
  }).buf;
  const [r] = parse(buf);
  assert.equal(r.headers["WARC-Type"], "resource");
  assert.equal(r.headers["WARC-Target-URI"], "http://x/WARC-Type: evil");
});
