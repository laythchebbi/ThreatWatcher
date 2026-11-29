require("./helpers/env");
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const https = require("node:https");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { capturePage } = require("../src/services/evidence/capture");

let server;
let port;
let seen = [];
before(async () => {
  server = http.createServer((req, res) => {
    seen.push({ url: req.url, rawHeaders: req.rawHeaders });
    if (req.url === "/r") {
      res.writeHead(302, { location: `http://login.test:${port}/final?x=1` });
      return res.end();
    }
    if (req.url === "/private") {
      res.writeHead(302, { location: "http://meta.test/latest/" });
      return res.end();
    }
    if (req.url === "/loop") {
      res.writeHead(302, { location: "/loop" });
      return res.end();
    }
    if (req.url === "/trickle") {
      // answers, then sends one byte at a time and never ends
      res.writeHead(200, { "content-type": "text/html" });
      res.write("<title>phish</title>");
      const timer = setInterval(() => res.write("x"), 50);
      res.on("close", () => clearInterval(timer));
      return undefined;
    }
    if (req.url === "/big") {
      res.writeHead(200, { "content-type": "text/html", "content-length": 50_000 });
      return res.end("x".repeat(50_000));
    }
    // chunked on purpose: the WARC must keep the framing the server sent
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "X-Odd-Case": "Kept" });
    res.write("<html><title>Acme sign in</title>");
    res.end('<body><input type="password"></body></html>');
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});
after(() => server.close());

const asked = [];
const resolver = {
  resolve4: async (name) => {
    asked.push(name);
    if (name === "meta.test") return ["169.254.169.254"];
    if (name === "nowhere.test") throw Object.assign(new Error("nx"), { code: "ENOTFOUND" });
    return ["127.0.0.1"];
  },
  resolve6: async () => {
    throw new Error("none");
  },
};
const opts = (over = {}) => ({ resolver, allowPrivate: true, port, insecure: true, ...over });

test("keeps the raw response bytes, the request as sent and the decoded payload", async () => {
  seen = [];
  const cap = await capturePage("acme-c0rp.test", opts());
  assert.equal(cap.error, null);
  assert.equal(cap.exchanges.length, 1);
  const ex = cap.exchanges[0];
  assert.equal(ex.url, `http://acme-c0rp.test:${port}/`);
  assert.equal(ex.ip, "127.0.0.1");
  assert.equal(ex.status, 200);
  const raw = ex.response.toString();
  assert.match(raw, /^HTTP\/1\.1 200 OK\r\n/);
  assert.match(raw, /X-Odd-Case: Kept\r\n/);
  assert.match(raw, /Transfer-Encoding: chunked\r\n/);
  assert.match(raw, /\r\n0\r\n\r\n$/); // last chunk kept
  assert.equal(
    ex.body.toString(),
    '<html><title>Acme sign in</title><body><input type="password"></body></html>'
  );
  const head = ex.request.toString();
  assert.match(head, /^GET \/ HTTP\/1\.1\r\n/);
  assert.ok(head.endsWith("\r\n\r\n"));
  // what the server received is exactly what the WARC says was sent
  const got = seen[0].rawHeaders;
  for (let i = 0; i < got.length; i += 2) assert.ok(head.includes(`${got[i]}: ${got[i + 1]}\r\n`));
  assert.match(head, /Accept-Encoding: identity/);
  assert.equal(cap.finalUrl, ex.url);
});

test("follows redirects with the guard on every hop", async () => {
  asked.length = 0;
  const cap = await capturePage("acme-c0rp.test", opts({ path: "/r" }));
  assert.equal(cap.error, null);
  assert.deepEqual(
    cap.exchanges.map((e) => e.status),
    [302, 200]
  );
  assert.equal(cap.exchanges[1].url, `http://login.test:${port}/final?x=1`);
  assert.deepEqual(asked, ["acme-c0rp.test", "login.test"]);
});

test("a redirect to a private address stops the capture", async () => {
  const cap = await capturePage("acme-c0rp.test", opts({ path: "/private" }));
  assert.equal(cap.error, "private_target");
  assert.equal(cap.exchanges.length, 1);
});

test("an unresolved name records no exchange", async () => {
  const cap = await capturePage("nowhere.test", opts());
  assert.equal(cap.error, "unresolved");
  assert.equal(cap.exchanges.length, 0);
});

test("redirect loops end after the hop limit", async () => {
  const cap = await capturePage("acme-c0rp.test", opts({ path: "/loop", maxHops: 3 }));
  assert.equal(cap.error, "too_many_redirects");
  assert.equal(cap.exchanges.length, 4);
});

test("responses over the cap are cut and marked", async () => {
  const cap = await capturePage("acme-c0rp.test", opts({ path: "/big", maxResponseBytes: 10_000 }));
  assert.equal(cap.error, null);
  const ex = cap.exchanges[0];
  assert.equal(ex.truncated, "length");
  assert.equal(ex.response.length, 10_000);
  assert.ok(ex.body.length < 10_000);
});

test("a site that answers and then trickles keeps what it sent, marked by time", async () => {
  const cap = await capturePage("acme-c0rp.test", opts({ path: "/trickle", timeoutMs: 300 }));
  assert.equal(cap.error, null);
  assert.equal(cap.exchanges.length, 1);
  const ex = cap.exchanges[0];
  assert.equal(ex.truncated, "time");
  assert.equal(ex.status, 200);
  assert.match(ex.body.toString(), /^<title>phish<\/title>x*/);
  assert.equal(ex.contentType, "text/html");
});

function hasOpenssl() {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test(
  "HTTPS records the chain and accepts a bad certificate",
  { skip: !hasOpenssl() && "no openssl" },
  async (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-tls-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "1",
        "-keyout",
        path.join(dir, "k.pem"),
        "-out",
        path.join(dir, "c.pem"),
        "-subj",
        "/CN=acme-c0rp.test",
        "-addext",
        "subjectAltName=DNS:acme-c0rp.test",
      ],
      { stdio: "ignore" }
    );
    const tlsServer = https.createServer(
      {
        key: fs.readFileSync(path.join(dir, "k.pem")),
        cert: fs.readFileSync(path.join(dir, "c.pem")),
      },
      (_req, res) => {
        res.writeHead(200, { "content-type": "text/html", "content-length": 5 });
        res.end("hello");
      }
    );
    await new Promise((r) => tlsServer.listen(0, "127.0.0.1", r));
    t.after(() => tlsServer.close());
    const cap = await capturePage("acme-c0rp.test", {
      resolver,
      allowPrivate: true,
      port: tlsServer.address().port,
    });
    assert.equal(cap.error, null);
    const ex = cap.exchanges[0];
    assert.match(ex.url, /^https:\/\//);
    assert.equal(ex.body.toString(), "hello");
    assert.equal(ex.tls.authorized, false);
    assert.match(ex.tls.protocol, /^TLSv1\.[23]$/);
    assert.equal(ex.tls.chain.length, 1);
    assert.equal(ex.tls.chain[0].subject.CN, "acme-c0rp.test");
    assert.match(ex.tls.chain[0].pem, /^-----BEGIN CERTIFICATE-----/);
    assert.equal(ex.tls.peerSha256, ex.tls.chain[0].fingerprint256);
  }
);
