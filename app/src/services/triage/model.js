/**
 * Per-customer logistic regression over the triage features, in plain JS. Label 1 is a
 * sighting the customer confirmed as a threat, 0 one they dismissed. L2 on the weights (not
 * the bias), balanced class weights, full-batch gradient descent with a step size from the
 * Lipschitz bound, so training is deterministic and needs no tuning.
 */
const { FEATURES } = require("./features");

const MIN_RATINGS = 10;
const MIN_PER_CLASS = 3;
const LAMBDA = 0.02;
const MAX_ITER = 5000;
const TOLERANCE = 1e-7;
const VERSION = 1;

const KEYS = FEATURES.map((f) => f.key);
const LABELS = new Map(FEATURES.map((f) => [f.key, f.label]));
const sigmoid = (z) => 1 / (1 + Math.exp(-z));

/** Enough ratings of both kinds to learn anything? */
function ready({ positives, negatives }) {
  return (
    positives + negatives >= MIN_RATINGS && positives >= MIN_PER_CLASS && negatives >= MIN_PER_CLASS
  );
}

/**
 * @param {{ features: Record<string, number>, label: number }[]} examples
 * @returns {null | { version: number, bias: number, weights: Record<string, number>,
 *   n: number, positives: number, negatives: number, agreed: number, lambda: number }}
 */
function train(examples) {
  const n = examples.length;
  const positives = examples.filter((e) => e.label === 1).length;
  const negatives = n - positives;
  if (!ready({ positives, negatives })) return null;

  const d = KEYS.length;
  const X = examples.map((e) => KEYS.map((k) => Number(e.features?.[k]) || 0));
  const y = examples.map((e) => (e.label === 1 ? 1 : 0));
  // Balanced: each class carries half the total weight.
  const c = y.map((v) => (v === 1 ? n / (2 * positives) : n / (2 * negatives)));
  // Hessian <= 0.25 * mean(c_i * |x_i|^2) + lambda, with the bias as a constant-1 feature.
  let lip = 0;
  for (let i = 0; i < n; i++) lip += c[i] * (1 + X[i].reduce((a, v) => a + v * v, 0));
  const step = 1 / ((0.25 * lip) / n + LAMBDA);

  const w = new Array(d).fill(0);
  let b = 0;
  for (let iter = 0; iter < MAX_ITER; iter++) {
    const gw = w.map((wj) => LAMBDA * wj);
    let gb = 0;
    for (let i = 0; i < n; i++) {
      let z = b;
      for (let j = 0; j < d; j++) z += w[j] * X[i][j];
      const r = (c[i] * (sigmoid(z) - y[i])) / n;
      gb += r;
      for (let j = 0; j < d; j++) gw[j] += r * X[i][j];
    }
    let worst = Math.abs(gb);
    b -= step * gb;
    for (let j = 0; j < d; j++) {
      w[j] -= step * gw[j];
      worst = Math.max(worst, Math.abs(gw[j]));
    }
    if (worst < TOLERANCE) break;
  }

  const weights = Object.fromEntries(KEYS.map((k, j) => [k, w[j]]));
  let agreed = 0;
  for (let i = 0; i < n; i++) {
    let z = b;
    for (let j = 0; j < d; j++) z += w[j] * X[i][j];
    if ((z >= 0 ? 1 : 0) === y[i]) agreed++;
  }
  return { version: VERSION, bias: b, weights, n, positives, negatives, agreed, lambda: LAMBDA };
}

/**
 * Probability that the customer would confirm this sighting, with the reasons.
 * `contributions` are weight × value on the log-odds scale, biggest effect first; the
 * starting point (`baseline`) is a sighting with no signals at all.
 * @param {{ bias: number, weights?: Record<string, number> | null } | null | undefined} model
 * @param {Record<string, number>} features
 */
function score(model, features) {
  if (!model || !model.weights) return null;
  let logit = model.bias;
  const contributions = [];
  for (const key of KEYS) {
    const x = Number(features?.[key]) || 0;
    const value = (model.weights[key] || 0) * x;
    logit += value;
    if (value !== 0) contributions.push({ key, label: LABELS.get(key), x, value });
  }
  contributions.sort((a, b) => Math.abs(b.value) - Math.abs(a.value));
  return { p: sigmoid(logit), logit, baseline: sigmoid(model.bias), contributions };
}

/** The learned weights, strongest first, for the "what it learned" table. */
function learned(model) {
  if (!model || !model.weights) return [];
  return KEYS.map((key) => ({ key, label: LABELS.get(key), weight: model.weights[key] || 0 }))
    .filter((r) => Math.abs(r.weight) >= 0.05)
    .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight));
}

module.exports = { train, score, ready, learned, sigmoid, MIN_RATINGS, MIN_PER_CLASS, VERSION };
