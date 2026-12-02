// Contrast guard: the colour tokens in styles.css must meet WCAG 2.2 AA.
// Tokens are hex so they can be parsed here; a failing pair names itself.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const css = fs.readFileSync(path.join(__dirname, "../src/public/css/styles.css"), "utf8");
const root = css.match(/:root\s*\{([\s\S]*?)\n\}/)[1];
const tokens = Object.fromEntries(
  [...root.matchAll(/--tw-([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b/g)].map((m) => [m[1], m[2]])
);

function luminance(hex) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}
function ratio(a, b) {
  assert.ok(tokens[a], `token --tw-${a} is a hex colour in :root`);
  assert.ok(tokens[b], `token --tw-${b} is a hex colour in :root`);
  const [x, y] = [luminance(tokens[a]), luminance(tokens[b])].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

test("text colours reach 4.5:1 on the surfaces they sit on", () => {
  const TEXT = [
    ["fg-0", "bg-0"],
    ["fg-0", "bg-1"],
    ["fg-1", "bg-1"],
    ["fg-2", "bg-1"],
    ["fg-2", "bg-2"],
    ["fg-3", "bg-1"],
    ["accent", "bg-1"],
    ["critical", "bg-1"],
    ["warn", "bg-1"],
    ["info", "bg-1"],
    ["safe", "bg-1"],
    ["safe", "bg-3"],
    ["accent-fg", "accent"],
  ];
  for (const [a, b] of TEXT)
    assert.ok(ratio(a, b) >= 4.5, `${a} on ${b}: ${ratio(a, b).toFixed(2)}`);
});

test("borders and focus colours reach 3:1", () => {
  for (const [a, b] of [
    ["line-strong", "bg-1"],
    ["accent", "bg-0"],
  ])
    assert.ok(ratio(a, b) >= 3, `${a} on ${b}: ${ratio(a, b).toFixed(2)}`);
});

test("there is one dark theme only", () => {
  assert.doesNotMatch(css, /\[data-theme="light"\]/);
});

test("status chips: one vocabulary, and every chip class a page uses is defined", () => {
  for (const name of ["ok", "pending", "warn", "bad", "info", "new"])
    assert.match(css, new RegExp(`\\.tw-chip-${name}\\s*\\{`), `.tw-chip-${name} is defined`);
  const views = path.join(__dirname, "../src/views");
  const files = fs
    .readdirSync(views, { recursive: true })
    .filter((f) => String(f).endsWith(".ejs"));
  const used = new Set();
  for (const f of files) {
    const text = fs.readFileSync(path.join(views, String(f)), "utf8");
    for (const m of text.matchAll(/tw-chip-([a-z]+)/g)) used.add(m[1]);
  }
  for (const name of used)
    assert.match(
      css,
      new RegExp(`\\.tw-chip-${name}\\b`),
      `.tw-chip-${name} is used in a view but not defined`
    );
});
