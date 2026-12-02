// Pure parsing and matching for the "Is this really us?" page.
require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  classify,
  normaliseHost,
  hostMatches,
  phoneDigits,
  phonesMatch,
} = require("../src/services/check/lookup");

test("classify reads emails, with or without a display name", () => {
  assert.deepEqual(classify("Billing@Acme.com"), { kind: "email", subject: "acme.com" });
  assert.deepEqual(classify("  ACME Billing <pay@acme.com>  "), {
    kind: "email",
    subject: "acme.com",
  });
  assert.deepEqual(classify("mailto:pay@acme.com"), { kind: "email", subject: "acme.com" });
  assert.deepEqual(classify("x@y@acme-pay.net"), { kind: "email", subject: "acme-pay.net" });
});

test("classify reads phone numbers as digits", () => {
  assert.deepEqual(classify("+1 (514) 555-0100"), { kind: "phone", subject: "15145550100" });
  assert.deepEqual(classify("00 33 1 23 45 67 89"), { kind: "phone", subject: "33123456789" });
  assert.deepEqual(classify("514.555.0100"), { kind: "phone", subject: "5145550100" });
});

test("classify reads URLs and bare hosts", () => {
  assert.deepEqual(classify("https://Login.Acme.com/reset?x=1"), {
    kind: "url",
    subject: "login.acme.com",
  });
  assert.deepEqual(classify("acme.com"), { kind: "url", subject: "acme.com" });
  assert.deepEqual(classify("www.acme.com./path"), { kind: "url", subject: "www.acme.com" });
  // userinfo trick: the real host is after the @
  assert.deepEqual(classify("https://acme.com@evil.net/login"), {
    kind: "url",
    subject: "evil.net",
  });
  // IDN to punycode
  assert.deepEqual(classify("https://аcme.com"), { kind: "url", subject: "xn--cme-5cd.com" });
});

test("classify refuses empty, oversized, IP and junk input", () => {
  for (const bad of [
    "",
    "   ",
    "x".repeat(2049),
    "hello",
    "http://",
    "12345",
    "javascript:alert(1)",
  ])
    assert.equal(classify(bad).error, "invalid", JSON.stringify(bad.slice(0, 20)));
  assert.equal(classify("http://192.168.1.10/login").error, "ip");
  assert.equal(classify("http://[::1]/").error, "ip");
  assert.equal(classify("pay@[10.0.0.1]").error, "invalid");
});

test("normaliseHost lowercases, strips the trailing dot and refuses junk", () => {
  assert.equal(normaliseHost("Acme.COM."), "acme.com");
  assert.equal(normaliseHost("bad host"), null);
  assert.equal(normaliseHost("localhost"), null);
  assert.equal(normaliseHost("-acme.com"), null);
});

test("hostMatches is equality or a subdomain, never a prefix trick", () => {
  assert.ok(hostMatches("acme.com", "acme.com"));
  assert.ok(hostMatches("login.acme.com", "acme.com"));
  assert.ok(!hostMatches("acme.com.evil.net", "acme.com"));
  assert.ok(!hostMatches("notacme.com", "acme.com"));
  assert.ok(!hostMatches("acme.co", "acme.com"));
});

test("phoneDigits keeps 7 to 15 digits and reads 00 as +", () => {
  assert.equal(phoneDigits("+1 514 555 0100"), "15145550100");
  assert.equal(phoneDigits("0033 1 23 45 67 89"), "33123456789");
  assert.equal(phoneDigits("123"), null);
  assert.equal(phoneDigits("1".repeat(16)), null);
  assert.equal(phoneDigits("555-CALL-NOW"), null);
});

test("phonesMatch allows a country code and one trunk 0, nothing looser", () => {
  assert.ok(phonesMatch("15145550100", "15145550100"));
  assert.ok(phonesMatch("5145550100", "15145550100"));
  assert.ok(phonesMatch("0123456789", "33123456789"));
  assert.ok(phonesMatch("21671234567", "71234567"));
  assert.ok(!phonesMatch("15145550101", "15145550100"));
  // shorter side under 7 digits is never a match
  assert.ok(!phonesMatch("550100", "15145550100"));
  // extra prefix longer than a country code
  assert.ok(!phonesMatch("5550100", "15145550100"));
});
