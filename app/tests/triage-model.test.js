const { test } = require("node:test");
const assert = require("node:assert/strict");
const { FEATURES, featuresOf } = require("../src/services/triage/features");
const { train, score, ready, MIN_RATINGS } = require("../src/services/triage/model");

const DAY = 24 * 3600_000;

test("featuresOf turns a sighting into values in [0, 1], one per feature", () => {
  const seen = new Date("2026-11-20T00:00:00Z");
  const sighting = {
    lookalike: "acme-c0rp.com",
    similarity: 0.9,
    punycode: false,
    substring: true,
    firstSeenAt: seen,
    dns: { resolves: true, a: ["1.2.3.4"], mx: ["mx.mail.example"], ns: ["ns1.ourdns.net"] },
    infra: { parked: false, cdn: true },
    cert: { firstIssuedAt: seen },
    http: { status: 200, hasPasswordForm: true, brandTermFound: true, similarity: 0.6 },
    rdap: {
      registrar: "Example Registrar, Inc.",
      registeredAt: new Date(seen.getTime() - 3 * DAY),
      ns: [],
    },
    ml: { score: 0.7 },
  };
  const domain = { ownRdap: { registrar: "example registrar inc", ns: ["NS1.OURDNS.NET"] } };
  const f = featuresOf(sighting, domain);
  assert.deepEqual(Object.keys(f).sort(), FEATURES.map((x) => x.key).sort());
  for (const [k, v] of Object.entries(f)) assert.ok(v >= 0 && v <= 1, `${k}=${v}`);
  assert.equal(f.similarity, 0.9);
  assert.equal(f.substring, 1);
  assert.equal(f.punycode, 0);
  assert.equal(f.mx, 1);
  assert.equal(f.cdn, 1);
  assert.equal(f.cert, 1);
  assert.equal(f.pageLive, 1);
  assert.equal(f.passwordForm, 1);
  assert.equal(f.pageSimilarity, 0.6);
  assert.equal(f.newRegistration, 1);
  assert.equal(f.sameRegistrar, 1);
  assert.equal(f.sharedNs, 1);
  assert.equal(f.classifier, 0.7);
});

test("featuresOf treats missing facts as absent signals, not errors", () => {
  const f = featuresOf({ lookalike: "x.com" }, {});
  assert.ok(Object.values(f).every((v) => v === 0));
});

test("an old registration and a 4xx page are not 'new' or 'live'", () => {
  const seen = new Date("2026-11-20T00:00:00Z");
  const f = featuresOf(
    {
      firstSeenAt: seen,
      rdap: { registeredAt: new Date(seen.getTime() - 400 * DAY) },
      http: { status: 404 },
    },
    {}
  );
  assert.equal(f.newRegistration, 0);
  assert.equal(f.pageLive, 0);
});

/** Threats have a password form; benign ones are parked. Everything else is noise. */
function examples() {
  const zero = Object.fromEntries(FEATURES.map((f) => [f.key, 0]));
  const out = [];
  for (let i = 0; i < 12; i++) {
    out.push({ features: { ...zero, passwordForm: 1, similarity: 0.8, resolves: 1 }, label: 1 });
    out.push({ features: { ...zero, parked: 1, similarity: 0.8, resolves: 1 }, label: 0 });
  }
  return out;
}

test("ready() wants enough ratings of both kinds", () => {
  assert.equal(ready({ positives: 9, negatives: 0 }), false);
  assert.equal(ready({ positives: 2, negatives: 20 }), false);
  assert.equal(ready({ positives: 3, negatives: 7 }), true);
  assert.equal(MIN_RATINGS, 10);
});

test("train learns which signals mark the customer's threats", () => {
  const m = train(examples());
  assert.ok(m.weights.passwordForm > 0.5, `passwordForm ${m.weights.passwordForm}`);
  assert.ok(m.weights.parked < -0.5, `parked ${m.weights.parked}`);
  assert.equal(m.n, 24);
  assert.equal(m.positives, 12);
  assert.equal(m.negatives, 12);
  assert.equal(m.agreed, 24);
  for (const v of Object.values(m.weights)) assert.ok(Number.isFinite(v));
});

test("train is deterministic", () => {
  assert.deepEqual(train(examples()), train(examples()));
});

test("train returns null when there are too few ratings", () => {
  assert.equal(train(examples().slice(0, 4)), null);
});

test("class weights keep a rare kind from being drowned out", () => {
  const zero = Object.fromEntries(FEATURES.map((f) => [f.key, 0]));
  const ex = [];
  for (let i = 0; i < 3; i++) ex.push({ features: { ...zero, passwordForm: 1 }, label: 1 });
  for (let i = 0; i < 40; i++) ex.push({ features: { ...zero, parked: i % 2 }, label: 0 });
  const m = train(ex);
  const s = score(m, { ...zero, passwordForm: 1 });
  assert.ok(s.p > 0.5, `p=${s.p}`);
});

test("score explains itself: contributions add up to the log-odds", () => {
  const m = train(examples());
  const zero = Object.fromEntries(FEATURES.map((f) => [f.key, 0]));
  const s = score(m, { ...zero, passwordForm: 1, similarity: 0.8, resolves: 1 });
  assert.ok(s.p > 0.8);
  const sum = m.bias + s.contributions.reduce((a, c) => a + c.value, 0);
  assert.ok(Math.abs(sum - s.logit) < 1e-9);
  assert.ok(Math.abs(1 / (1 + Math.exp(-s.logit)) - s.p) < 1e-12);
  // Biggest effect first, absent signals left out, plain labels for people.
  assert.equal(s.contributions[0].key, "passwordForm");
  assert.ok(s.contributions.every((c) => c.value !== 0));
  assert.match(s.contributions[0].label, /password/i);
  assert.ok(s.baseline > 0 && s.baseline < 1);
});

test("score of a model that is not trained is null", () => {
  assert.equal(score(null, {}), null);
});
