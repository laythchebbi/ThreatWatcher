require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  relevantCaa,
  caaAllows,
  issuerCaaDomains,
  unauthorizedCerts,
  certKey,
} = require("../src/services/watch/integrity/caa");

const err = (code) => Object.assign(new Error(code), { code });
const caaResolver = (table) => ({
  resolveCaa: async (name) => {
    const v = table[name];
    if (v === undefined) throw err("ENODATA");
    if (v instanceof Error) throw v;
    return v;
  },
});

test("relevantCaa climbs to the first name that has a CAA set", async () => {
  const resolver = caaResolver({
    "acme-corp.com": [
      { critical: 0, issue: "letsencrypt.org" },
      { critical: 0, issuewild: ";" },
      { critical: 0, iodef: "mailto:pki@acme-corp.com" },
    ],
    "shop.acme-corp.com": [{ critical: 0, issue: "digicert.com; cansignhttpexchanges=yes" }],
  });
  const apex = await relevantCaa("a.b.acme-corp.com", "acme-corp.com", { resolver });
  assert.deepEqual(apex, { at: "acme-corp.com", issue: ["letsencrypt.org"], issuewild: [""] });
  const shop = await relevantCaa("*.shop.acme-corp.com", "acme-corp.com", { resolver });
  assert.deepEqual(shop, { at: "shop.acme-corp.com", issue: ["digicert.com"], issuewild: [] });
  const none = await relevantCaa("x.acme-corp.com", "acme-corp.com", { resolver: caaResolver({}) });
  assert.equal(none.at, null);
  const broken = await relevantCaa("x.acme-corp.com", "acme-corp.com", {
    resolver: caaResolver({ "x.acme-corp.com": err("ETIMEOUT") }),
  });
  assert.equal(broken, null, "a failed lookup is unknown, not 'no CAA'");
});

test("caaAllows: issue, issuewild for wildcards, ';' forbids, no set allows all", () => {
  const set = { at: "acme-corp.com", issue: ["letsencrypt.org"], issuewild: [""] };
  assert.equal(caaAllows(set, false, ["letsencrypt.org"]), true);
  assert.equal(caaAllows(set, false, ["digicert.com"]), false);
  assert.equal(caaAllows(set, true, ["letsencrypt.org"]), false, "issuewild ';' forbids wildcards");
  const issueOnly = { at: "acme-corp.com", issue: ["pki.goog"], issuewild: [] };
  assert.equal(caaAllows(issueOnly, true, ["pki.goog"]), true, "issue governs wildcards too");
  const iodefOnly = { at: "acme-corp.com", issue: [], issuewild: [] };
  assert.equal(caaAllows(iodefOnly, false, ["anything.example"]), true);
  assert.equal(caaAllows({ at: null, issue: [], issuewild: [] }, false, ["x"]), true);
  assert.equal(caaAllows(set, false, []), null, "an issuer we cannot map is not judged");
});

test("issuer identifiers: Cert Spotter caa_domains first, then the crt.sh DN table", () => {
  assert.deepEqual(issuerCaaDomains({ issuer: "Whatever", caaDomains: ["Example-CA.com"] }), [
    "example-ca.com",
  ]);
  assert.ok(
    issuerCaaDomains({ issuer: "C=US, O=Let's Encrypt, CN=R11" }).includes("letsencrypt.org")
  );
  assert.ok(
    issuerCaaDomains({
      issuer: 'C=US, O="DigiCert Inc", CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1',
    }).includes("digicert.com")
  );
  assert.ok(
    issuerCaaDomains({ issuer: "C=US, O=Google Trust Services, CN=WR1" }).includes("pki.goog")
  );
  assert.ok(issuerCaaDomains({ issuer: "Let's Encrypt" }).includes("letsencrypt.org"));
  assert.deepEqual(issuerCaaDomains({ issuer: "C=XX, O=Unknown Regional CA, CN=X1" }), []);
});

test("unauthorizedCerts: own names only, newer than since, not yet alerted, one per issuance", async () => {
  const resolver = caaResolver({ "acme-corp.com": [{ critical: 0, issue: "letsencrypt.org" }] });
  const since = new Date("2026-11-20T00:00:00Z");
  const mk = (names, issuer, notBefore, tbs) => ({
    names,
    issuer,
    notBefore: new Date(notBefore),
    tbs,
  });
  const rogue = mk(
    ["login.acme-corp.com"],
    "C=US, O=DigiCert Inc, CN=X",
    "2026-11-25T00:00:00Z",
    "1"
  );
  const certs = [
    rogue,
    { ...rogue, tbs: "2" }, // crt.sh lists the precertificate and the certificate
    mk(
      ["acme-corp.com", "www.acme-corp.com"],
      "C=US, O=Let's Encrypt, CN=R11",
      "2026-11-25T00:00:00Z",
      "3"
    ),
    mk(["old.acme-corp.com"], "C=US, O=DigiCert Inc, CN=X", "2026-11-01T00:00:00Z", "4"),
    mk(["acme-c0rp.com"], "C=US, O=DigiCert Inc, CN=X", "2026-11-26T00:00:00Z", "5"),
    mk(["odd.acme-corp.com"], "C=XX, O=Unknown Regional CA", "2026-11-26T00:00:00Z", "6"),
  ];
  const found = await unauthorizedCerts("acme-corp.com", certs, {
    since,
    alerted: new Set(),
    resolver,
  });
  assert.equal(found.length, 1);
  assert.deepEqual(found[0].names, ["login.acme-corp.com"]);
  assert.deepEqual(found[0].allowed, ["letsencrypt.org"]);
  assert.equal(found[0].key, certKey(rogue));
  const again = await unauthorizedCerts("acme-corp.com", certs, {
    since,
    alerted: new Set([certKey(rogue)]),
    resolver,
  });
  assert.equal(again.length, 0);
});
