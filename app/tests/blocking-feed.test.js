require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const feed = require("../src/services/blocking/feed");

const NOW = new Date("2026-11-29T12:00:00Z");
const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

const entries = [
  {
    _id: "6750aa00aa00aa00aa00aa01",
    host: "acme-c0rp.com",
    status: "active",
    expiresAt: new Date("2026-12-29T12:00:00Z"),
    domainName: "acme-corp.com",
  },
  {
    _id: "6750aa00aa00aa00aa00aa02",
    host: "acme-corp.net",
    status: "pending",
    expiresAt: new Date("2026-12-29T12:00:00Z"),
    domainName: "acme-corp.com",
  },
  {
    _id: "6750aa00aa00aa00aa00aa03",
    host: "acmecorp.io",
    status: "active",
    expiresAt: new Date("2026-11-29T11:00:00Z"),
    domainName: "acme-corp.com",
  },
];

test("the payload lists only active, unexpired entries as three TABL rows each", () => {
  const p = feed.buildPayload({
    account: "6750bb00bb00bb00bb00bb00",
    entries,
    protectedDomains: ["acme-corp.com", "fabrikam.com"],
    now: NOW,
  });
  assert.equal(p.v, 1);
  assert.equal(p.account, "6750bb00bb00bb00bb00bb00");
  assert.equal(p.generatedAt, "2026-11-29T12:00:00.000Z");
  assert.equal(p.notAfter, "2026-12-02T12:00:00.000Z");
  assert.deepEqual(p.protected, ["acme-corp.com", "fabrikam.com"]);
  assert.deepEqual(
    p.entries.map((e) => [e.listType, e.value]),
    [
      ["Sender", "acme-c0rp.com"],
      ["Sender", "*.acme-c0rp.com"],
      ["Url", "acme-c0rp.com"],
    ]
  );
  for (const e of p.entries) {
    assert.equal(e.expiresAt, "2026-12-29T12:00:00.000Z");
    assert.match(e.notes, /^TW 6750aa00aa00aa00aa00aa01/);
    assert.ok(e.notes.length <= 100);
  }
  assert.equal(new Set(p.entries.map((e) => e.id)).size, 3);
});

test("the signed body verifies with the public key, and any change breaks it", () => {
  const p = feed.buildPayload({ account: "a", entries, protectedDomains: [], now: NOW });
  const body = feed.signFeed(p, privateKey);
  assert.equal(body.v, 1);
  assert.equal(body.alg, "RS256");
  const jwk = feed.publicJwk(privateKey);
  assert.equal(body.kid, jwk.kid);
  assert.match(jwk.kid, /^[0-9a-f]{16}$/);
  assert.deepEqual(feed.verifyFeed(body, jwk), p);

  const tampered = JSON.parse(Buffer.from(body.payload, "base64").toString("utf8"));
  tampered.entries[0].value = "acme-corp.com";
  const bad = { ...body, payload: Buffer.from(JSON.stringify(tampered)).toString("base64") };
  assert.equal(feed.verifyFeed(bad, jwk), null);
  const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  assert.equal(feed.verifyFeed(body, feed.publicJwk(other)), null);
  assert.equal(feed.verifyFeed({ ...body, alg: "none" }, jwk), null);
});

test("the signing key loads from a PEM file and must be RSA of at least 2048 bits", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-feedkey-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const good = path.join(dir, "good.pem");
  fs.writeFileSync(good, privateKey.export({ type: "pkcs8", format: "pem" }));
  assert.equal(feed.loadKey(good).asymmetricKeyType, "rsa");
  const small = path.join(dir, "small.pem");
  const k1024 = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
  fs.writeFileSync(small, k1024.export({ type: "pkcs8", format: "pem" }));
  assert.throws(() => feed.loadKey(small), /2048/);
  const ec = path.join(dir, "ec.pem");
  const kec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  fs.writeFileSync(ec, kec.export({ type: "pkcs8", format: "pem" }));
  assert.throws(() => feed.loadKey(ec), /RSA/);
  assert.equal(feed.loadKey(undefined), null);
});
