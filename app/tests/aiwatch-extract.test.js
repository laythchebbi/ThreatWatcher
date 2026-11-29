require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { extractHosts, extractPhones } = require("../src/services/aiwatch/extract");

test("hosts come from URLs, markdown links, bare names and email addresses", () => {
  const text = [
    "Sign in at https://Login.Acme-Corp.com/auth?next=/ or [the portal](http://portal.acmecorp-help.net/x).",
    "Some people use acme-support.io, others mail help@acme-mail.co.uk.",
    "Old page: <https://www.acme-corp.com>.",
  ].join("\n");
  assert.deepEqual(extractHosts(text).sort(), [
    "acme-mail.co.uk",
    "acme-support.io",
    "login.acme-corp.com",
    "portal.acmecorp-help.net",
    "www.acme-corp.com",
  ]);
});

test("trailing punctuation, ports and trailing dots are stripped; duplicates collapse", () => {
  const hosts = extractHosts(
    "Go to acme.com. Or ACME.COM, or https://acme.com:8443/login! acme.com."
  );
  assert.deepEqual(hosts, ["acme.com"]);
});

test("IPs, file names, versions and single labels are not hosts", () => {
  const text =
    "Run setup.exe or read README.md and config.json, see index.html, v2.1.3, 10.0.0.1, http://192.168.1.1/, localhost, e.g. the app, i.e. this, node.js.";
  assert.deepEqual(extractHosts(text), []);
});

test("punycode names are kept", () => {
  assert.deepEqual(extractHosts("visit xn--acm-9la.com now"), ["xn--acm-9la.com"]);
});

test("empty and non-string input give nothing", () => {
  assert.deepEqual(extractHosts(""), []);
  assert.deepEqual(extractHosts(/** @type {any} */ (null)), []);
  assert.deepEqual(extractPhones(/** @type {any} */ (undefined)), []);
});

test("phone numbers in common formats are normalised to + and digits", () => {
  const text = [
    "Call 1-800-555-0199 or (800) 555-0142.",
    "From abroad: +1 (514) 555-0100, UK +44 20 7946 0958, FR +33 1 23 45 67 89.",
    "Toll free 800.555.0123.",
  ].join("\n");
  assert.deepEqual(
    extractPhones(text).sort(),
    [
      "+18005550123",
      "+18005550142",
      "+18005550199",
      "+15145550100",
      "+33123456789",
      "+442079460958",
    ].sort()
  );
});

test("dates, years, prices, order numbers and long digit runs are not phone numbers", () => {
  const text =
    "Opened 2026-11-29, since 1998, costs $1,299.00, order 1234567890123456789, ref 12345, ISBN 978-3-16-148410-0 and v1.2.3.4.";
  assert.deepEqual(extractPhones(text), []);
});
