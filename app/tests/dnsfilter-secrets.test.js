require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const secrets = require("../src/services/dnsfilter/secrets");
const dnsConfig = require("../src/services/dnsfilter/config");

test("seal and open round-trip; the sealed form hides the value", () => {
  const sealed = secrets.seal("cf-token-123");
  assert.match(sealed, /^v1\./);
  assert.ok(!sealed.includes("cf-token-123"));
  assert.equal(secrets.open(sealed), "cf-token-123");
  assert.notEqual(secrets.seal("cf-token-123"), sealed, "fresh IV each time");
});

test("a tampered or foreign value does not open", () => {
  const sealed = secrets.seal("x");
  const parts = sealed.split(".");
  parts[3] = Buffer.from("y").toString("base64url");
  assert.equal(secrets.open(parts.join(".")), null);
  assert.equal(secrets.open("v1.nope"), null);
  assert.equal(secrets.open(""), null);
  assert.equal(secrets.open(undefined), null);
});

test("hashToken gives a stable sha-256 hex and newToken 43 url-safe characters", () => {
  const t = secrets.newToken();
  assert.match(t, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(secrets.hashToken(t), secrets.hashToken(t));
  assert.match(secrets.hashToken(t), /^[0-9a-f]{64}$/);
});

test("config defaults and bounds", () => {
  assert.equal(dnsConfig.load({}).DNSFILTER_MAX_ACTIVE, 500);
  assert.equal(dnsConfig.load({ DNSFILTER_MAX_ACTIVE: "20" }).DNSFILTER_MAX_ACTIVE, 20);
  assert.throws(() => dnsConfig.load({ DNSFILTER_MAX_ACTIVE: "0" }), /DNSFILTER_MAX_ACTIVE/);
  assert.throws(() => dnsConfig.load({ DNSFILTER_MAX_ACTIVE: "6000" }), /DNSFILTER_MAX_ACTIVE/);
});
