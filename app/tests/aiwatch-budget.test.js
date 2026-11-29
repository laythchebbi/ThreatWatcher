require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createBudget, costOf } = require("../src/services/aiwatch/budget");
const { questionsFor, isLoginQuestion } = require("../src/services/aiwatch/questions");

const provider = { price: { inputPerMTok: 1, outputPerMTok: 10 }, maxOutputTokens: 1000 };

test("cost is tokens times the per-million price", () => {
  assert.equal(costOf(provider, { inputTokens: 1_000_000, outputTokens: 0 }), 1);
  assert.equal(costOf(provider, { inputTokens: 0, outputTokens: 100_000 }), 1);
});

test("a call is refused when its worst case would pass the cap; actual usage is charged", () => {
  // Worst case of one short question: about 0.00002 input + 0.01 output.
  const budget = createBudget(0.025);
  assert.equal(budget.reserve(provider, "acme login"), true);
  budget.charge(provider, { inputTokens: 20, outputTokens: 1000 });
  assert.equal(budget.reserve(provider, "acme login"), true);
  budget.charge(provider, { inputTokens: 20, outputTokens: 1000 });
  assert.equal(budget.reserve(provider, "acme login"), false, "third call would pass $0.025");
  assert.equal(budget.capped, true);
  assert.ok(Math.abs(budget.spent - 0.02004) < 1e-9);
});

test("a cheap answer leaves room for more calls than the worst case", () => {
  const budget = createBudget(0.025);
  for (let i = 0; i < 5; i += 1) {
    assert.equal(budget.reserve(provider, "q"), true);
    budget.charge(provider, { inputTokens: 10, outputTokens: 100 });
  }
  assert.equal(budget.capped, false);
});

test("questions use the label with hyphens as spaces and one brand term", () => {
  const qs = questionsFor({ name: "acme-corp.com", terms: ["AcmePay", "Other"] });
  assert.ok(qs.includes("acme corp login"));
  assert.ok(qs.includes("acme corp support phone number"));
  assert.ok(qs.includes("AcmePay login"));
  assert.ok(!qs.some((q) => q.includes("Other")));
  assert.ok(qs.length <= 8);
  assert.equal(new Set(qs).size, qs.length);
});

test("a term equal to the label is not asked twice", () => {
  const qs = questionsFor({ name: "acme.com", terms: ["acme"] });
  assert.equal(qs.length, 4);
});

test("login questions are told apart from contact questions", () => {
  assert.equal(isLoginQuestion("acme login page URL"), true);
  assert.equal(isLoginQuestion("acme support phone number"), false);
});
