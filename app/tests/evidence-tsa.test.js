require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");
const der = require("../src/services/evidence/der");
const tsa = require("../src/services/evidence/tsa");

const FIX = path.join(__dirname, "fixtures/tsa");
const data = fs.readFileSync(path.join(FIX, "data.txt"));
const hash = crypto.createHash("sha256").update(data).digest();
const nonce = BigInt(JSON.parse(fs.readFileSync(path.join(FIX, "meta.json"), "utf8")).nonce);
const response = (alg) => fs.readFileSync(path.join(FIX, `response-${alg}.tsr`));

function hasOpenssl() {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

test("der round-trips integers, OIDs, octets and sequences", () => {
  const buf = der.seq(
    der.int(1),
    der.oid("2.16.840.1.101.3.4.2.1"),
    der.octets(hash),
    der.int(nonce)
  );
  const top = der.read(buf);
  assert.equal(top.tag, 0x30);
  const [v, o, h, n] = der.children(top);
  assert.equal(der.decodeInt(v.value), 1n);
  assert.equal(der.decodeOid(o.value), "2.16.840.1.101.3.4.2.1");
  assert.deepEqual(h.value, hash);
  assert.equal(der.decodeInt(n.value), nonce);
  // a high first bit gets a leading zero so the integer stays positive
  assert.deepEqual(der.int(0x80n), Buffer.from([0x02, 0x02, 0x00, 0x80]));
  // long-form length
  const long = der.octets(Buffer.alloc(300));
  assert.equal(der.read(long).value.length, 300);
});

test("der refuses truncated input", () => {
  const buf = der.seq(der.octets(Buffer.alloc(10)));
  assert.throws(() => der.read(buf.subarray(0, 5)), /truncated/);
});

test("buildRequest encodes version 1, SHA-256 imprint, nonce and certReq", () => {
  const req = tsa.buildRequest(hash, { nonce });
  const [version, imprint, n, certReq] = der.children(der.read(req));
  assert.equal(der.decodeInt(version.value), 1n);
  const [alg, digest] = der.children(imprint);
  assert.equal(der.decodeOid(der.children(alg)[0].value), "2.16.840.1.101.3.4.2.1");
  assert.deepEqual(digest.value, hash);
  assert.equal(der.decodeInt(n.value), nonce);
  assert.equal(certReq.tag, 0x01);
  assert.equal(certReq.value[0], 0xff);
});

test("OpenSSL reads the request we build", { skip: !hasOpenssl() && "no openssl" }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-tsq-"));
  try {
    const file = path.join(dir, "q.tsq");
    fs.writeFileSync(file, tsa.buildRequest(hash, { nonce }));
    const text = execFileSync("openssl", ["ts", "-query", "-in", file, "-text"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    assert.match(text, /Hash Algorithm: sha256/);
    assert.match(text, new RegExp(`Nonce: 0x${nonce.toString(16).toUpperCase()}`));
    assert.match(text, /Certificate required: yes/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

for (const alg of ["rsa", "ec"]) {
  test(`an OpenSSL ${alg.toUpperCase()} token parses and verifies`, () => {
    const parsed = tsa.parseResponse(response(alg));
    assert.equal(parsed.status, 0);
    const info = tsa.inspectToken(parsed.token, { hash, nonce });
    assert.deepEqual(info.problems, []);
    assert.equal(info.ok, true);
    assert.ok(info.genTime instanceof Date && !Number.isNaN(info.genTime.getTime()));
    assert.equal(info.hashAlg, "sha256");
    assert.equal(info.policy, "1.3.6.1.4.1.99999.1");
    assert.match(info.signer.subject, new RegExp(`Test TSA ${alg}`));
    assert.equal((info.certsPem.match(/BEGIN CERTIFICATE/g) || []).length, 2);
    assert.equal(info.chainsToPublicRoot, false);
    assert.equal(info.anchor, null); // valid, but nothing vouches for this test root
  });
}

test("a pinned root anchors the token; another root does not", () => {
  const { token } = tsa.parseResponse(response("rsa"));
  const root = new crypto.X509Certificate(fs.readFileSync(path.join(FIX, "ca.pem")));
  assert.equal(tsa.inspectToken(token, { hash, nonce, anchors: [root] }).anchor, "pinned");
  const stranger = new crypto.X509Certificate(
    tsa.inspectToken(token, { hash, nonce }).certsPem.split(/(?=-----BEGIN)/)[0]
  );
  // pinning the signer itself also anchors; pinning an unrelated public root does not
  assert.equal(tsa.inspectToken(token, { hash, nonce, anchors: [stranger] }).anchor, "pinned");
  const unrelated = new crypto.X509Certificate(require("node:tls").rootCertificates[0]);
  assert.equal(tsa.inspectToken(token, { hash, nonce, anchors: [unrelated] }).anchor, null);
});

test("a token whose named signer is missing is refused", () => {
  const { token } = tsa.parseResponse(response("ec"));
  // drop the certificates field: the SignerInfo then names a certificate the token lacks
  const top = der.read(token);
  const [type, wrapped] = der.children(top);
  const sd = der.children(der.children(wrapped)[0]);
  const without = sd.filter((n, i) => !(i > 2 && n.tag === 0xa0)).map((n) => n.raw);
  const rebuilt = der.seq(type.raw, der.explicit(0, der.seq(...without)));
  const info = tsa.inspectToken(rebuilt, { hash, nonce });
  assert.equal(info.ok, false);
  assert.ok(info.problems.includes("signer_not_found"));
});

test("readCapped stops at the limit", async () => {
  const big = new Response("x".repeat(5000));
  assert.equal(await tsa.readCapped(big, 1000), null);
  const small = await tsa.readCapped(new Response("abc"), 1000);
  assert.equal(small.toString(), "abc");
});

test("a token over another hash is refused", () => {
  const { token } = tsa.parseResponse(response("rsa"));
  const other = crypto.createHash("sha256").update("other").digest();
  const info = tsa.inspectToken(token, { hash: other, nonce });
  assert.equal(info.ok, false);
  assert.ok(info.problems.includes("imprint_mismatch"));
});

test("a token with another nonce is refused", () => {
  const { token } = tsa.parseResponse(response("rsa"));
  const info = tsa.inspectToken(token, { hash, nonce: nonce + 1n });
  assert.ok(info.problems.includes("nonce_mismatch"));
});

test("a changed signature byte is caught", () => {
  const { token } = tsa.parseResponse(response("rsa"));
  const bad = Buffer.from(token);
  bad[bad.length - 1] ^= 0xff; // the signature is the last field of the last SignerInfo
  const info = tsa.inspectToken(bad, { hash, nonce });
  assert.equal(info.ok, false);
  assert.ok(info.problems.includes("bad_signature"));
});

test("a changed time inside TSTInfo is caught", () => {
  const { token } = tsa.parseResponse(response("ec"));
  const bad = Buffer.from(token);
  const at = bad.indexOf(Buffer.from("2026"));
  assert.ok(at > 0);
  bad[at + 3] = bad[at + 3] === 0x37 ? 0x38 : 0x37;
  const info = tsa.inspectToken(bad, { hash, nonce });
  assert.equal(info.ok, false);
  assert.ok(info.problems.includes("digest_mismatch"));
});

test("a rejection is reported with its status text", () => {
  const reply = der.seq(der.seq(der.int(2), der.seq(der.utf8("bad request"))));
  const parsed = tsa.parseResponse(reply);
  assert.equal(parsed.status, 2);
  assert.deepEqual(parsed.statusText, ["bad request"]);
  assert.equal(parsed.token, null);
});

test("requestTimestamp posts a timestamp query and checks the reply", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return new Response(response("rsa"), {
      status: 200,
      headers: { "content-type": "application/timestamp-reply" },
    });
  };
  const out = await tsa.requestTimestamp(data, {
    url: "https://tsa.test/tsr",
    fetchImpl,
    nonce,
    spacingMs: 0,
  });
  assert.equal(seen.url, "https://tsa.test/tsr");
  assert.equal(seen.init.method, "POST");
  assert.equal(seen.init.headers["Content-Type"], "application/timestamp-query");
  const [, imprint] = der.children(der.read(Buffer.from(seen.init.body)));
  assert.deepEqual(der.children(imprint)[1].value, hash);
  assert.equal(out.ok, true);
  assert.ok(Buffer.isBuffer(out.token));
  assert.deepEqual(out.reply, response("rsa"));
  assert.ok(out.genTime instanceof Date);
  assert.match(out.serial, /^[0-9a-f]+$/);
});

test("requestTimestamp reports HTTP errors and junk replies", async () => {
  const http500 = async () => new Response("no", { status: 500 });
  const junk = async () => new Response("<html>", { status: 200 });
  const opts = { url: "https://tsa.test/tsr", nonce, spacingMs: 0 };
  const a = await tsa.requestTimestamp(data, { ...opts, fetchImpl: http500 });
  assert.equal(a.ok, false);
  assert.equal(a.error, "http_500");
  const b = await tsa.requestTimestamp(data, { ...opts, fetchImpl: junk });
  assert.equal(b.ok, false);
  assert.equal(b.error, "bad_response");
  const c = await tsa.requestTimestamp(data, {
    ...opts,
    fetchImpl: async () => {
      throw Object.assign(new Error("down"), { code: "ECONNREFUSED" });
    },
  });
  assert.equal(c.error, "ECONNREFUSED");
});
