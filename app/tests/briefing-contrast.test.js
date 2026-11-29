// The briefing card is read on paper and in email: its hex tokens must meet WCAG 2.2 AA,
// and the PDF must draw with the same colours.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const css = fs.readFileSync(path.join(__dirname, "../src/public/css/briefing.css"), "utf8");
const root = css.match(/:root\s*\{([\s\S]*?)\n\}/)[1];
const tokens = Object.fromEntries(
  [...root.matchAll(/--bc-([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g)].map((m) => [m[1], m[2]])
);

function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
function ratio(a, b) {
  assert.ok(tokens[a] && tokens[b], `--bc-${a} and --bc-${b} are hex colours in :root`);
  const [x, y] = [luminance(tokens[a]), luminance(tokens[b])].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

test("card text reaches 4.5:1 on paper, the panel and the highlight", () => {
  for (const [a, b] of [
    ["ink", "paper"],
    ["muted", "paper"],
    ["ink", "panel"],
    ["muted", "panel"],
    ["ink", "mark"],
    ["link", "paper"],
  ])
    assert.ok(ratio(a, b) >= 4.5, `${a} on ${b}: ${ratio(a, b).toFixed(2)}`);
});

test("the missing-character bar and underline reach 3:1 on the panel and the highlight", () => {
  assert.ok(ratio("mark-line", "panel") >= 3);
  assert.ok(ratio("mark-line", "mark") >= 3);
});

test("the PDF uses the same colours as the stylesheet", () => {
  const pdf = fs.readFileSync(path.join(__dirname, "../src/services/briefing/pdf.js"), "utf8");
  for (const k of ["ink", "muted", "rule", "panel", "mark", "mark-line"])
    assert.ok(pdf.toLowerCase().includes(`"${tokens[k].toLowerCase()}"`), `${k} ${tokens[k]}`);
});
