const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { parseColor, isDark, scanHtml, renderGrid } = require("../src/services/qr/html");
const { DEFAULT_LIMITS } = require("../src/services/qr/limits");

const fx = (name) => fs.readFileSync(path.join(__dirname, "fixtures", "qr", name), "utf8");

/** A rows x cols table where `dark(r, c)` picks the cell colour attribute. */
function table(rows, cols, dark, attrs = "") {
  let html = `<table${attrs}>`;
  for (let r = 0; r < rows; r++) {
    html += "<tr>";
    for (let c = 0; c < cols; c++) html += `<td${dark(r, c) ? ' bgcolor="#000"' : ""}></td>`;
    html += "</tr>";
  }
  return `${html}</table>`;
}

test("parseColor and isDark", () => {
  assert.deepEqual(parseColor("#000"), [0, 0, 0]);
  assert.deepEqual(parseColor("#FFFFFF"), [255, 255, 255]);
  assert.deepEqual(parseColor(" rgb(10, 20, 30) "), [10, 20, 30]);
  assert.deepEqual(parseColor("rgba(10,20,30,0.5)"), [10, 20, 30]);
  assert.deepEqual(parseColor("Black"), [0, 0, 0]);
  assert.deepEqual(parseColor("#11223344"), [17, 34, 51]);
  assert.equal(parseColor("transparent"), null);
  assert.equal(parseColor("url(x.png)"), null);
  assert.equal(parseColor("#12"), null);
  assert.equal(isDark([0, 0, 0]), true);
  assert.equal(isDark([17, 17, 17]), true);
  assert.equal(isDark([200, 200, 200]), false);
  assert.equal(isDark([0, 0, 255]), true); // dark blue reads dark
});

test("scanHtml: a bgcolor table becomes a module grid", () => {
  const { tables } = scanHtml(fx("table.html"), DEFAULT_LIMITS);
  assert.equal(tables.length, 1);
  const g = tables[0].grid;
  assert.equal(g.length, 25);
  assert.equal(g[0].length, 25);
  // Finder pattern corner: 7 dark modules across the top-left.
  assert.deepEqual(g[0].slice(0, 7), [true, true, true, true, true, true, true]);
  assert.equal(g[1][1], false);
});

test("scanHtml: class rules, colspan runs and table background", () => {
  const { tables } = scanHtml(fx("table-css.html"), DEFAULT_LIMITS);
  assert.equal(tables.length, 1);
  const g = tables[0].grid;
  assert.ok(g.length >= 21);
  assert.ok(
    g.every((row) => row.length === g[0].length),
    "colspans expand to a full row"
  );
  assert.deepEqual(g[0].slice(0, 7), [true, true, true, true, true, true, true]);
});

test("scanHtml: inline style backgrounds and row inheritance", () => {
  let html = "<table>";
  for (let r = 0; r < 21; r++) {
    const rowStyle = r === 0 ? ' style="background:#000"' : "";
    html += `<tr${rowStyle}>`;
    for (let c = 0; c < 21; c++) {
      html +=
        c === 5 && r > 0 ? '<td style="width:3px;background-color: rgb(0,0,0)"></td>' : "<td></td>";
    }
    html += "</tr>";
  }
  const { tables } = scanHtml(`${html}</table>`, DEFAULT_LIMITS);
  const g = tables[0].grid;
  assert.ok(g[0].every(Boolean), "row background reaches every cell");
  assert.equal(g[3][5], true);
  assert.equal(g[3][4], false);
});

test("scanHtml: rowspan fills the rows below", () => {
  let html = "<table>";
  for (let r = 0; r < 21; r++) {
    html += "<tr>";
    if (r === 0) html += '<td rowspan="3" bgcolor="black"></td>';
    for (let c = r < 3 ? 1 : 0; c < 21; c++) html += "<td></td>";
    html += "</tr>";
  }
  const { tables } = scanHtml(`${html}</table>`, DEFAULT_LIMITS);
  const g = tables[0].grid;
  assert.deepEqual([g[0][0], g[1][0], g[2][0], g[3][0]], [true, true, true, false]);
  assert.equal(g[1].length, 21);
});

test("scanHtml: small, one-colour and oversize tables are not candidates", () => {
  assert.equal(
    scanHtml(
      table(10, 10, () => true),
      DEFAULT_LIMITS
    ).tables.length,
    0
  );
  assert.equal(
    scanHtml(
      table(30, 30, () => false),
      DEFAULT_LIMITS
    ).tables.length,
    0
  );
  const big = scanHtml(
    table(205, 21, (r, c) => (r + c) % 2 === 0),
    DEFAULT_LIMITS
  );
  assert.equal(big.tables.length, 0);
  // Absurd spans are clamped, not allocated.
  const spans = scanHtml(
    `<table>${'<tr><td colspan="99999999" bgcolor="#000"></td><td></td></tr>'.repeat(25)}</table>`,
    DEFAULT_LIMITS
  );
  assert.equal(spans.tables.length, 0);
});

test("scanHtml: stops after maxTables candidates", () => {
  const one = table(21, 21, (r, c) => (r * c) % 3 === 0);
  const { tables, skipped } = scanHtml(one.repeat(5), { ...DEFAULT_LIMITS, maxTables: 2 });
  assert.equal(tables.length, 2);
  assert.deepEqual(skipped, ["too_many_tables"]);
});

test("scanHtml: hostile <style> text is read in linear time", () => {
  for (const css of ["a".repeat(1_000_000), "a{".repeat(500_000), "}{".repeat(500_000)]) {
    const start = Date.now();
    scanHtml(`<style>${css}</style>`, DEFAULT_LIMITS);
    assert.ok(Date.now() - start < 2000, `took ${Date.now() - start} ms`);
  }
});

test("scanHtml: images in document order with their sources and table cells", () => {
  const png = Buffer.from("fake").toString("base64");
  const html = `
    <img src="https://tracker.example/p.gif">
    <img src="cid:top@x" width="120" height="60">
    <img src="data:image/png;base64,${png}">
    <img src="CID:%3Cbottom@x%3E">
    <table><tr><td><img src="cid:q1"></td><td><img src="cid:q2"></td></tr>
    <tr><td><img src="cid:q3" style="width: 40px; height:30px"></td></tr></table>`;
  const { images } = scanHtml(html, DEFAULT_LIMITS);
  assert.deepEqual(
    images.map((i) => i.cid || (i.data ? "data" : "?")),
    ["top@x", "data", "<bottom@x>", "q1", "q2", "q3"]
  );
  assert.deepEqual(images[0].display, { width: 120, height: 60 });
  assert.equal(images[1].data.toString(), "fake");
  assert.equal(images[0].cell, null);
  assert.deepEqual(images[3].cell, { table: 0, row: 0, col: 0 });
  assert.deepEqual(images[4].cell, { table: 0, row: 0, col: 1 });
  assert.deepEqual(images[5].cell, { table: 0, row: 1, col: 0 });
  assert.deepEqual(images[5].display, { width: 40, height: 30 });
});

test("scanHtml: an oversize data: URI is refused", () => {
  const big = "A".repeat(2000);
  const { images, skipped } = scanHtml(`<img src="data:image/png;base64,${big}">`, {
    ...DEFAULT_LIMITS,
    maxImageBytes: 100,
  });
  assert.equal(images.length, 0);
  assert.deepEqual(skipped, ["data_uri_too_large"]);
});

test("renderGrid: 4 px a module with a 4-module quiet zone", () => {
  const grid = [
    [true, false],
    [false, true],
  ];
  const img = renderGrid(grid);
  assert.equal(img.width, (2 + 8) * 4);
  assert.equal(img.data[(16 * img.width + 16) * 4], 0);
  assert.equal(img.data[(16 * img.width + 20) * 4], 255);
  assert.equal(img.data[0], 255);
});
