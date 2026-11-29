require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { createPdf, encodeText, textWidth, wrap } = require("../src/lib/pdf");

function which(bin) {
  try {
    execFileSync("which", [bin], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function sample() {
  const doc = createPdf({ title: "Scan (acme.com)", producer: "Example MSP" });
  const p = doc.page();
  p.rect(40, 40, 515, 60, { fill: [0.1, 0.2, 0.3] });
  p.text(50, 80, "Hello (world) \\ back", { size: 18, font: "bold", color: [1, 1, 1] });
  p.line(40, 120, 555, 120, { color: [0.5, 0.5, 0.5], width: 0.5 });
  p.text(50, 140, "Second line, café", { size: 11 });
  doc.page().text(50, 80, "Page two", { size: 11 });
  return doc.toBuffer();
}

test("the file has a header, a trailer and xref offsets that point at their objects", () => {
  const buf = sample();
  const s = buf.toString("latin1");
  assert.ok(s.startsWith("%PDF-1.4\n"));
  assert.ok(s.trimEnd().endsWith("%%EOF"));
  const startxref = Number(/startxref\n(\d+)\n%%EOF/.exec(s)[1]);
  assert.equal(s.slice(startxref, startxref + 4), "xref");
  const [, count] = /xref\n0 (\d+)\n/.exec(s.slice(startxref)).map(Number);
  const rows = s
    .slice(startxref)
    .split("\n")
    .slice(2, 2 + count);
  assert.equal(rows[0], "0000000000 65535 f ");
  for (let i = 1; i < count; i++) {
    const off = Number(rows[i].slice(0, 10));
    assert.equal(s.slice(off, off + `${i} 0 obj`.length), `${i} 0 obj`, `object ${i}`);
  }
  assert.match(s, /\/Count 2/);
  assert.match(s, /\/BaseFont \/Helvetica-Bold/);
  assert.match(s, /\/Producer \(Example MSP\)/);
  // stream lengths are exact
  for (const m of s.matchAll(/\/Length (\d+) >>\nstream\n/g)) {
    const start = m.index + m[0].length;
    assert.equal(s.slice(start + Number(m[1]), start + Number(m[1]) + 10), "\nendstream");
  }
});

test("text is escaped and anything outside Latin-1 prints as ?", () => {
  assert.equal(encodeText("a(b)c\\d"), "a\\(b\\)c\\\\d");
  assert.equal(encodeText("tab\there\nnew"), "tab here new");
  assert.equal(encodeText("ok é 東京 — \u0085"), "ok \\351 ?? ? ?");
});

test("wrap breaks on spaces within the width and textWidth grows with size", () => {
  assert.ok(textWidth("WWWW", 10) > textWidth("iiii", 10));
  assert.equal(textWidth("abc", 20), 2 * textWidth("abc", 10));
  const lines = wrap("one two three four five six seven eight nine ten", 80, 10);
  assert.ok(lines.length > 1);
  for (const l of lines) assert.ok(textWidth(l, 10) <= 80 || !l.includes(" "));
  assert.equal(lines.join(" "), "one two three four five six seven eight nine ten");
});

test("pdftotext reads the text and pdffonts lists Helvetica (skipped when poppler is absent)", (t) => {
  if (!which("pdftotext") || !which("pdffonts")) return t.skip("poppler not installed");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tw-pdf-"));
  const file = path.join(dir, "s.pdf");
  fs.writeFileSync(file, sample());
  const text = execFileSync("pdftotext", ["-layout", file, "-"], { encoding: "utf8" });
  assert.match(text, /Hello \(world\) \\ back/);
  assert.match(text, /Second line, café/);
  assert.match(text, /Page two/);
  const fonts = execFileSync("pdffonts", [file], { encoding: "utf8" });
  assert.match(fonts, /Helvetica-Bold/);
  assert.match(fonts, /Helvetica\s/);
  fs.rmSync(dir, { recursive: true, force: true });
});
