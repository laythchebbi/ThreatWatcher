// HTML parts of a reported message: QR codes drawn as tables, and the <img> list (in document
// order, with table cells) that the image and split decoders work from. Remote image URLs are
// never fetched.
const cheerio = require("cheerio");

const MIN_QR_SIDE = 21; // QR version 1
const MAX_IMAGES = 500;

/** @type {Record<string, [number, number, number]>} */
const NAMED = {
  black: [0, 0, 0],
  white: [255, 255, 255],
  red: [255, 0, 0],
  green: [0, 128, 0],
  blue: [0, 0, 255],
  navy: [0, 0, 128],
  maroon: [128, 0, 0],
  purple: [128, 0, 128],
  gray: [128, 128, 128],
  grey: [128, 128, 128],
  silver: [192, 192, 192],
  yellow: [255, 255, 0],
  darkblue: [0, 0, 139],
  darkgray: [169, 169, 169],
  darkgrey: [169, 169, 169],
  dimgray: [105, 105, 105],
  dimgrey: [105, 105, 105],
};

/** @param {number[]} a @returns {[number, number, number]} */
function rgb3(a) {
  return [a[0], a[1], a[2]];
}

/**
 * @param {unknown} value
 * @returns {[number, number, number] | null}
 */
function parseColor(value) {
  const s = String(value ?? "")
    .replace(/!important/i, "")
    .trim()
    .toLowerCase();
  if (!s) return null;
  const hex = /^#([0-9a-f]{3,8})$/.exec(s);
  if (hex) {
    const h = hex[1];
    if (h.length === 3 || h.length === 4) {
      return rgb3([0, 1, 2].map((i) => parseInt(h[i] + h[i], 16)));
    }
    if (h.length === 6 || h.length === 8) {
      return rgb3([0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)));
    }
    return null;
  }
  const rgb = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(?:,\s*[\d.]+%?\s*)?\)$/.exec(
    s
  );
  if (rgb) return rgb3([1, 2, 3].map((i) => Math.min(255, Number(rgb[i]))));
  return NAMED[s] ? [...NAMED[s]] : null;
}

/** @param {[number, number, number]} rgb */
function isDark(rgb) {
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2] < 128;
}

/**
 * The background colour a CSS declaration list sets, last one winning.
 * @param {string} style
 */
function backgroundFromStyle(style) {
  let color = null;
  for (const decl of String(style || "").split(";")) {
    const i = decl.indexOf(":");
    if (i < 0) continue;
    const key = decl.slice(0, i).trim().toLowerCase();
    const value = decl.slice(i + 1);
    if (key === "background-color") {
      color = parseColor(value) || color;
    } else if (key === "background") {
      for (const token of value.match(/rgba?\([^)]*\)|#[0-9a-f]+|[a-z]+/gi) || []) {
        const c = parseColor(token);
        if (c) {
          color = c;
          break;
        }
      }
    }
  }
  return color;
}

/**
 * Single-class rules from <style> blocks: `.k { background: #000 }`, `td.k { ... }`.
 * @param {import("cheerio").CheerioAPI} $
 */
function classRules($) {
  /** @type {Map<string, [number, number, number]>} */
  const rules = new Map();
  const css = $("style")
    .map((_, el) => $(el).text())
    .get()
    .join("\n");
  // Split by hand: a regex over the rule text backtracks quadratically on hostile CSS
  // (200 KB without braces took 27 s).
  for (const chunk of css.split("}")) {
    const open = chunk.lastIndexOf("{");
    if (open < 0) continue;
    const color = backgroundFromStyle(chunk.slice(open + 1));
    if (!color) continue;
    const selectors = chunk.slice(chunk.lastIndexOf("{", open - 1) + 1, open);
    for (const sel of selectors.split(",")) {
      const c = /^(?:td|th|tr|table)?\.([a-z_][\w-]*)$/i.exec(sel.trim());
      if (c) rules.set(c[1], color);
    }
  }
  return rules;
}

/**
 * @param {import("cheerio").Cheerio<any>} $el
 * @param {Map<string, [number, number, number]>} rules
 */
function ownColor($el, rules) {
  const attr = parseColor($el.attr("bgcolor"));
  if (attr) return attr;
  const style = backgroundFromStyle($el.attr("style") || "");
  if (style) return style;
  let fromClass = null;
  for (const cls of String($el.attr("class") || "").split(/\s+/)) {
    if (rules.has(cls)) fromClass = rules.get(cls);
  }
  return fromClass;
}

/**
 * The table's own rows, in order, without the rows of nested tables.
 * @param {import("cheerio").CheerioAPI} $
 * @param {any} table
 */
function rowsOf($, table) {
  const rows = [];
  $(table)
    .children()
    .each((_, child) => {
      const $c = $(child);
      if ($c.is("tr")) rows.push(child);
      else if ($c.is("tbody, thead, tfoot")) $c.children("tr").each((__, tr) => void rows.push(tr));
    });
  return rows;
}

/** @param {unknown} v @param {number} max */
function span(v, max) {
  const n = parseInt(String(v ?? "1"), 10);
  return Number.isFinite(n) && n >= 1 ? Math.min(n, max) : 1;
}

/**
 * Module grid (true = dark) of a table that could be a QR code, or null.
 * @param {import("cheerio").CheerioAPI} $
 * @param {any} table
 * @param {Map<string, [number, number, number]>} rules
 * @param {number} maxSide
 * @returns {boolean[][] | null}
 */
function tableGrid($, table, rules, maxSide) {
  const rows = rowsOf($, table);
  if (rows.length < MIN_QR_SIDE || rows.length > maxSide) return null;
  const $table = $(table);
  const tableDark = isDark(ownColor($table, rules) || [255, 255, 255]);
  /** @type {(boolean | undefined)[][]} */
  const grid = rows.map(() => []);
  const rowDark = [];
  for (let r = 0; r < rows.length; r++) {
    const $tr = $(rows[r]);
    const trColor = ownColor($tr, rules);
    const base = trColor ? isDark(trColor) : tableDark;
    rowDark.push(base);
    let c = 0;
    for (const cell of $tr.children("td, th").toArray()) {
      const $td = $(cell);
      while (grid[r][c] !== undefined) c++;
      const cs = span($td.attr("colspan"), maxSide + 1);
      const rs = span($td.attr("rowspan"), rows.length - r);
      if (c + cs > maxSide) return null;
      const color = ownColor($td, rules);
      const dark = color ? isDark(color) : base;
      for (let y = r; y < r + rs; y++) for (let x = c; x < c + cs; x++) grid[y][x] = dark;
      c += cs;
    }
  }
  const width = Math.max(...grid.map((row) => row.length));
  if (width < MIN_QR_SIDE || width > maxSide) return null;
  let darkCount = 0;
  const out = grid.map((row, r) =>
    Array.from({ length: width }, (_, x) => {
      const v = row[x] === undefined ? rowDark[r] : row[x];
      if (v) darkCount++;
      return v;
    })
  );
  if (darkCount === 0 || darkCount === width * rows.length) return null;
  return out;
}

/** @param {string | undefined} v @param {number} max */
function px(v, max) {
  const n = parseInt(String(v ?? ""), 10);
  return Number.isFinite(n) && n >= 1 && n <= max ? n : null;
}

/**
 * @typedef {{
 *   cid?: string,
 *   data?: Buffer,
 *   display: { width: number | null, height: number | null } | null,
 *   cell: { table: number, row: number, col: number } | null,
 * }} HtmlImage
 */

/**
 * @param {string} html
 * @param {import("./limits").QrLimits} limits
 * @returns {{ tables: { grid: boolean[][] }[], images: HtmlImage[], skipped: string[] }}
 */
function scanHtml(html, limits) {
  const $ = cheerio.load(html);
  const rules = classRules($);
  /** @type {string[]} */
  const skipped = [];
  /** @type {any[]} */
  const allTables = $("table").toArray();

  const tables = [];
  for (const t of allTables) {
    const grid = tableGrid($, t, rules, limits.maxTableSide);
    if (!grid) continue;
    if (tables.length >= limits.maxTables) {
      skipped.push("too_many_tables");
      break;
    }
    tables.push({ grid });
  }

  /** @type {Map<any, any[]>} */
  const rowCache = new Map();
  /** @type {HtmlImage[]} */
  const images = [];
  for (const el of $("img").toArray().slice(0, MAX_IMAGES)) {
    const $img = $(el);
    const src = String($img.attr("src") || "").trim();
    /** @type {HtmlImage} */
    const entry = { display: null, cell: null };
    const cid = /^cid:(.+)$/is.exec(src);
    const data = /^data:image\/[a-z0-9.+-]+(?:;[^,;]*)*;base64,(.*)$/is.exec(src);
    if (cid) {
      try {
        entry.cid = decodeURIComponent(cid[1]);
      } catch {
        entry.cid = cid[1];
      }
    } else if (data) {
      const b64 = data[1].replace(/\s+/g, "");
      if (Math.floor((b64.length * 3) / 4) > limits.maxImageBytes) {
        skipped.push("data_uri_too_large");
        continue;
      }
      entry.data = Buffer.from(b64, "base64");
    } else {
      continue; // remote or relative: never fetched
    }

    const style = String($img.attr("style") || "");
    const sw = /(?:^|;)\s*width\s*:\s*(\d+)px/i.exec(style);
    const sh = /(?:^|;)\s*height\s*:\s*(\d+)px/i.exec(style);
    const width = px(sw ? sw[1] : $img.attr("width"), limits.maxImageSide);
    const height = px(sh ? sh[1] : $img.attr("height"), limits.maxImageSide);
    if (width || height) entry.display = { width, height };

    const td = $img.closest("td, th");
    if (td.length) {
      const tr = td.parent();
      const table = tr.closest("table");
      const t = allTables.indexOf(table.get(0));
      if (t >= 0) {
        if (!rowCache.has(table.get(0))) rowCache.set(table.get(0), rowsOf($, table.get(0)));
        const row = rowCache.get(table.get(0)).indexOf(tr.get(0));
        const col = tr.children("td, th").index(td);
        if (row >= 0 && col >= 0) entry.cell = { table: t, row, col };
      }
    }
    images.push(entry);
  }
  return { tables, images, skipped: [...new Set(skipped)] };
}

/**
 * Draw a module grid: `modulePx` pixels a module, `quiet` modules of white around it.
 * @param {boolean[][]} grid
 * @returns {import("./images").Rgba}
 */
function renderGrid(grid, modulePx = 4, quiet = 4) {
  const rows = grid.length;
  const cols = grid[0].length;
  const width = (cols + 2 * quiet) * modulePx;
  const height = (rows + 2 * quiet) * modulePx;
  const data = new Uint8ClampedArray(width * height * 4).fill(255);
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      if (!grid[r][c]) continue;
      for (let dy = 0; dy < modulePx; dy++) {
        const y = (r + quiet) * modulePx + dy;
        for (let dx = 0; dx < modulePx; dx++) {
          const i = (y * width + (c + quiet) * modulePx + dx) * 4;
          data[i] = data[i + 1] = data[i + 2] = 0;
        }
      }
    }
  }
  return { width, height, data };
}

module.exports = { parseColor, isDark, scanHtml, renderGrid };
