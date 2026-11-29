require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  normalise,
  compact,
  distance,
  tokens,
  matchName,
  bump,
  pypiCandidates,
} = require("../src/services/codewatch/match");

const terms = [{ term: "acmecorp" }, { term: "acme" }];

test("normalise follows each ecosystem's rules", () => {
  assert.equal(normalise("pypi", "Acme__Corp.SDK"), "acme-corp-sdk");
  assert.equal(normalise("npm", "@Acme/SDK"), "@acme/sdk");
  assert.equal(normalise("nuget", "Acme.Corp.Sdk"), "acme.corp.sdk");
  assert.equal(normalise("github", "Acme-Corp"), "acme-corp");
});

test("compact drops scope marks and separators", () => {
  assert.equal(compact("@acme-corp/sdk"), "acmecorpsdk");
  assert.equal(compact("Acme.Corp_SDK"), "acmecorpsdk");
});

test("tokens split on separators and camel case", () => {
  assert.deepEqual(tokens("@acme/LoginHelper"), ["acme", "login", "helper"]);
  assert.deepEqual(tokens("acme_sso-api"), ["acme", "sso", "api"]);
});

test("distance counts a transposition as one edit", () => {
  assert.equal(distance("acme", "acme"), 0);
  assert.equal(distance("acme", "amce"), 1);
  assert.equal(distance("acme", "acmee"), 1);
  assert.equal(distance("acme", "xyz"), 4);
});

test("exact brand name on a code host", () => {
  const m = matchName({ platform: "github", name: "acme-corp" }, { terms });
  assert.equal(m.type, "exact");
  assert.equal(m.term, "acmecorp");
  assert.equal(m.severity, "medium");
});

test("a typo of the brand", () => {
  const m = matchName({ platform: "npm", name: "acmecrop" }, { terms });
  assert.equal(m.type, "typo");
  assert.equal(m.severity, "medium");
  assert.equal(matchName({ platform: "npm", name: "acnecorpxy" }, { terms }), null);
});

test("contains: plain is low, with a risk word is medium", () => {
  const plain = matchName({ platform: "npm", name: "acmecorp-colors" }, { terms });
  assert.equal(plain.type, "contains");
  assert.equal(plain.severity, "low");
  const risky = matchName({ platform: "pypi", name: "acmecorp-login" }, { terms });
  assert.equal(risky.type, "contains");
  assert.equal(risky.severity, "medium");
});

test("a 4-character term matches only as a whole token", () => {
  const short = [{ term: "acme" }];
  assert.equal(matchName({ platform: "npm", name: "acme-sdk" }, { terms: short }).type, "contains");
  assert.equal(matchName({ platform: "npm", name: "acmeticulous" }, { terms: short }), null);
});

test("own packages: exact name skipped, confusable and typo high, other ecosystem medium", () => {
  const ownPackages = [{ ecosystem: "npm", name: "@acme/sdk" }];
  assert.equal(matchName({ platform: "npm", name: "@acme/sdk" }, { terms, ownPackages }), null);
  const conf = matchName({ platform: "npm", name: "acme-sdk" }, { terms, ownPackages });
  assert.equal(conf.type, "own_confusable");
  assert.equal(conf.ownPackage, "@acme/sdk");
  assert.equal(conf.severity, "high");
  const typo = matchName({ platform: "npm", name: "@acme/sdkk" }, { terms, ownPackages });
  assert.equal(typo.type, "own_typo");
  assert.equal(typo.severity, "high");
  const other = matchName({ platform: "pypi", name: "acme-sdk" }, { terms, ownPackages });
  assert.equal(other.type, "own_elsewhere");
  assert.equal(other.severity, "medium");
});

test("results owned by an own account are skipped", () => {
  const ownAccounts = [
    { platform: "github", name: "acme-corp" },
    { platform: "npm", name: "acme" },
  ];
  assert.equal(matchName({ platform: "github", name: "acme-corp" }, { terms, ownAccounts }), null);
  assert.equal(
    matchName(
      { platform: "github", name: "acme-corp/login", owner: "Acme-Corp" },
      { terms, ownAccounts }
    ),
    null
  );
  // npm: a scope or a maintainer that is ours
  assert.equal(matchName({ platform: "npm", name: "@acme/x-login" }, { terms, ownAccounts }), null);
  assert.equal(
    matchName({ platform: "npm", name: "acme-login", owners: ["acme"] }, { terms, ownAccounts }),
    null
  );
  // the same account name on another platform is not ours
  assert.ok(matchName({ platform: "gitlab", name: "acme-corp" }, { terms, ownAccounts }));
});

test("repositories match on their own name, not the owner path", () => {
  const m = matchName(
    { platform: "github", name: "someone/acmecorp-sso", owner: "someone" },
    { terms }
  );
  assert.equal(m.type, "contains");
  assert.equal(
    matchName({ platform: "github", name: "acmecorp/tools", owner: "acmecorp" }, { terms }),
    null
  );
});

test("a result created in the last 30 days goes one level up, never to critical", () => {
  const now = new Date("2026-11-29T00:00:00Z");
  const fresh = new Date("2026-11-20T00:00:00Z");
  const m = matchName(
    { platform: "npm", name: "acmecorp-colors", sourceCreatedAt: fresh },
    { terms, now }
  );
  assert.equal(m.severity, "medium");
  const own = matchName(
    { platform: "npm", name: "acme-sdk", sourceCreatedAt: fresh },
    { terms, ownPackages: [{ ecosystem: "npm", name: "@acme/sdk" }], now }
  );
  assert.equal(own.severity, "high");
  assert.equal(bump("high"), "high");
  assert.equal(bump("low"), "medium");
});

test("pypiCandidates: brand suffixes and typo variants of own packages, bounded", () => {
  const names = pypiCandidates({
    terms: [{ term: "acmecorp" }],
    ownPackages: [{ ecosystem: "pypi", name: "acme-tools" }],
    limit: 60,
  });
  assert.ok(names.includes("acmecorp"));
  assert.ok(names.includes("acmecorp-sdk"));
  assert.ok(names.includes("python-acmecorp"));
  assert.ok(names.includes("acmetools"), "separator dropped");
  assert.ok(names.includes("acme-tool"), "deletion");
  assert.ok(!names.includes("acme-tools"), "own package itself is not probed");
  assert.ok(names.length <= 60);
  assert.equal(new Set(names).size, names.length);
});
