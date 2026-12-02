/**
 * CSV for the evidence export. English files use commas; French files use semicolons, which is
 * what Excel expects in a French locale. Both start with a UTF-8 byte order mark so accents open
 * correctly, and end lines with CRLF (RFC 4180).
 */

const BOM = "\uFEFF";
const SEPARATORS = { en: ",", fr: ";" };
// A spreadsheet runs a cell that starts with one of these as a formula (CSV injection).
const FORMULA_START = /^[=+\-@\t\r]/;

/** "2026-11-29T08:05:00Z": seconds precision is enough for evidence, and shorter to read. */
const isoUtc = (d) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

/**
 * One cell as CSV text.
 * @param {unknown} value
 * @param {string} sep
 */
function cell(value, sep) {
  let s;
  if (value === null || value === undefined) s = "";
  else if (value instanceof Date) s = isoUtc(value);
  else if (Array.isArray(value)) s = value.join(", ");
  else s = String(value);
  if (FORMULA_START.test(s)) s = `'${s}`;
  return s.includes(sep) || /["\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * @param {string[]} headers
 * @param {unknown[][]} rows
 * @param {"en" | "fr"} lang
 */
function toCsv(headers, rows, lang) {
  const sep = SEPARATORS[lang] || ",";
  const line = (r) => r.map((v) => cell(v, sep)).join(sep);
  return `${BOM}${[headers, ...rows].map(line).join("\r\n")}\r\n`;
}

module.exports = { toCsv, cell, isoUtc };
