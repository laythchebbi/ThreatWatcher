require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { normalise, assertPublic, isReservedTld } = require("../src/services/free-scan/domain");

test("normalise strips scheme, path, port, www. and case; IDN goes to punycode", () => {
  assert.deepEqual(normalise("  HTTPS://www.Acme.com/login?x=1 "), { name: "acme.com" });
  assert.deepEqual(normalise("acme.com:8443"), { name: "acme.com" });
  assert.deepEqual(normalise("acme.co.uk."), { name: "acme.co.uk" });
  assert.deepEqual(normalise("bücher.de"), { name: "xn--bcher-kva.de" });
});

test("normalise refuses private, internal and malformed names with a reason", () => {
  const refused = {
    "": "empty",
    localhost: "single_label",
    "10.0.0.1": "ip_literal",
    "[::1]": "ip_literal",
    "::1": "ip_literal",
    "printer.local": "reserved",
    "intranet.corp": "reserved",
    "nas.home.arpa": "reserved",
    "box.internal": "reserved",
    "x.lan": "reserved",
    "foo.test": "reserved",
    "foo.onion": "reserved",
    "example.com": "reserved",
    "example.org": "reserved",
    "a.b.c.example": "reserved",
    "a.b.acme.com": "too_deep",
    "acme.123": "bad_tld",
    "-acme.com": "bad_label",
    "ac_me.com": "bad_label",
    [`${"a".repeat(64)}.com`]: "bad_label",
    [`${"a.".repeat(130)}com`]: "too_long",
    "user:pw@acme.com": "bad_label",
  };
  for (const [input, reason] of Object.entries(refused)) {
    assert.deepEqual(normalise(input), { error: reason }, input);
  }
});

test("three labels are fine only under a short second level (co.uk style)", () => {
  assert.deepEqual(normalise("acme.com.au"), { name: "acme.com.au" });
  assert.deepEqual(normalise("mail.acmecorp.com"), { error: "too_deep" });
});

test("isReservedTld covers names built from permutations too", () => {
  assert.equal(isReservedTld("acme.local"), true);
  assert.equal(isReservedTld("acme-login.com"), false);
});

function stubResolver(table) {
  const answer = (kind) => async (name) => {
    const v = table[`${kind}:${name}`];
    if (!v) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    return v;
  };
  return {
    resolve4: answer("a"),
    resolve6: answer("aaaa"),
    resolveMx: answer("mx"),
    resolveNs: answer("ns"),
  };
}

test("assertPublic refuses names that point inside, and names with no records", async () => {
  const resolver = stubResolver({
    "a:acme.com": ["93.184.216.34"],
    "a:inside.com": ["93.184.216.34", "10.1.2.3"],
    "aaaa:v6inside.com": ["fd00::1"],
    "mx:mailonly.com": [{ exchange: "mx.mailonly.com", priority: 10 }],
  });
  assert.deepEqual(await assertPublic("acme.com", { resolver }), { ok: true });
  assert.deepEqual(await assertPublic("mailonly.com", { resolver }), { ok: true });
  assert.deepEqual(await assertPublic("inside.com", { resolver }), { error: "private_target" });
  assert.deepEqual(await assertPublic("v6inside.com", { resolver }), { error: "private_target" });
  assert.deepEqual(await assertPublic("nothing.com", { resolver }), { error: "not_found" });
});
