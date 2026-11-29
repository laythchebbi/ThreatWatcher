// The one door from decoded QR text to the pipeline. Every payload the worker reports goes
// through acceptPayload(), which runs in the main process: it cleans the labels, keeps the raw
// text, and turns the text into normalised http(s) URLs.

const MAX_URL_LENGTH = 2048;
const MAX_URLS = 50;
const MAX_PAYLOADS = 100;
const MAX_PAYLOAD_CHARS = 4096;
const MAX_LABEL = 200;
const KINDS = new Set(["image", "pdf", "html-table", "split"]);

const TOKEN = /\b(?:https?:\/\/|www\.)[^\s<>"'`]+/gi;
const BARE_HOST =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::\d{1,5})?(?:[/?#][^\s<>"'`]*)?$/i;
const INVISIBLE = /[\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]/g;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/g;
const TRAILING = ".,;:!?)]}'\"\u00bb>";

/**
 * @typedef {"image" | "pdf" | "html-table" | "split"} QrKind
 * @typedef {{ kind: QrKind, where: string }} QrSource
 * @typedef {{
 *   urls: { url: string, sources: QrSource[] }[],
 *   payloads: ({ text: string } & QrSource)[],
 *   skipped: { where: string, reason: string }[],
 *   timedOut: boolean,
 * }} QrResult
 */

/** @returns {QrResult} */
function newResult() {
  return { urls: [], payloads: [], skipped: [], timedOut: false };
}

/** @param {unknown} s */
function cleanLabel(s) {
  return String(s ?? "")
    .replace(CONTROL, " ")
    .replace(INVISIBLE, "")
    .slice(0, MAX_LABEL);
}

/** Drop trailing punctuation, keeping a ")" that closes a "(" inside the token. */
function trimToken(token) {
  let t = token;
  while (t && TRAILING.includes(t[t.length - 1])) {
    if (t.endsWith(")") && count(t, "(") >= count(t, ")")) break;
    t = t.slice(0, -1);
  }
  return t;
}

function count(s, ch) {
  return s.split(ch).length - 1;
}

/**
 * Every http(s) URL in a decoded text, normalised, in order, without duplicates.
 * @param {unknown} text
 * @returns {string[]}
 */
function urlsFromPayload(text) {
  const s = String(text ?? "")
    .replace(INVISIBLE, "")
    .replace(CONTROL, " ");
  let tokens = s.match(TOKEN) || [];
  if (!tokens.length) {
    const lone = s.trim();
    if (BARE_HOST.test(lone)) tokens = [lone];
  }
  /** @type {string[]} */
  const out = [];
  for (const raw of tokens) {
    let t = trimToken(raw);
    if (!/^https?:\/\//i.test(t)) t = `http://${t}`;
    let u;
    try {
      u = new URL(t);
    } catch {
      continue;
    }
    if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) continue;
    if (u.href.length > MAX_URL_LENGTH) continue;
    if (!out.includes(u.href)) out.push(u.href);
  }
  return out;
}

/**
 * Record one decoded QR text and the URLs in it.
 * @param {QrResult} result
 * @param {unknown} text
 * @param {{ kind?: unknown, where?: unknown }} source
 */
function acceptPayload(result, text, source) {
  const kind = /** @type {QrKind} */ (
    KINDS.has(String(source.kind)) ? String(source.kind) : "image"
  );
  const where = cleanLabel(source.where);
  const body = String(text ?? "").slice(0, MAX_PAYLOAD_CHARS);
  const src = { kind, where };

  const dup = result.payloads.some((p) => p.text === body && p.kind === kind && p.where === where);
  if (!dup && result.payloads.length < MAX_PAYLOADS) result.payloads.push({ text: body, ...src });

  for (const url of urlsFromPayload(body)) {
    const known = result.urls.find((u) => u.url === url);
    if (known) {
      if (!known.sources.some((s) => s.kind === kind && s.where === where)) known.sources.push(src);
    } else if (result.urls.length < MAX_URLS) {
      result.urls.push({ url, sources: [src] });
    }
  }
}

/**
 * @param {QrResult} result
 * @param {unknown} where
 * @param {unknown} reason
 */
function addSkip(result, where, reason) {
  const w = cleanLabel(where);
  const r = cleanLabel(reason);
  if (!result.skipped.some((s) => s.where === w && s.reason === r)) {
    result.skipped.push({ where: w, reason: r });
  }
}

module.exports = {
  urlsFromPayload,
  acceptPayload,
  addSkip,
  newResult,
  cleanLabel,
  MAX_URLS,
  MAX_PAYLOADS,
};
