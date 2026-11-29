const cheerio = require("cheerio");

/**
 * ClickFix page detector (spec 2026-11-29-clickfix-detector-design.md).
 * Static only: the page's HTML and inline script are read as text and never run.
 */

const EVIDENCE_MAX = 160;

// The page writes to the clipboard.
const COPY_API = [
  /\bclipboard\b[\s"'`[\].]*write(?:Text)?["'`\]]*\s*\(/i,
  /\bexecCommand\s*\(\s*["'`]copy["'`]/i,
  /\bclipboardData\s*\.\s*setData\s*\(/i,
];

// A shell command where prose does not normally sit (script, attributes, hidden fields).
const COMMAND = [
  /\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w|["'(]|iwr\b|irm\b|iex\b|invoke-|start-|\$)/i,
  /\bmshta(?:\.exe)?\s+\S/i,
  /\|\s*iex\b|\biex\s*\(|\binvoke-expression\b/i,
  /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\s+["'(]?https?:/i,
  /\s-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}/i,
  /\bcmd(?:\.exe)?\s+\/[ck]\b/i,
  /\bcertutil(?:\.exe)?\s+[-/]urlcache\b/i,
  /\bbitsadmin(?:\.exe)?\s+\/transfer\b/i,
  /\brundll32(?:\.exe)?\s+\S/i,
  /\bregsvr32(?:\.exe)?\b[^\n]{0,60}\/i:/i,
  /\bmsiexec(?:\.exe)?\b[^\n]{0,40}https?:/i,
  /\b[wc]script(?:\.exe)?\s+\S*\.(?:js|jse|vbs|vbe|wsf)\b/i,
  /\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i,
  /\bosascript\s+-e\b/i,
  /\bbase64\s+(?:-d|--decode)\b[^\n]{0,40}\|\s*(?:ba|z)?sh\b/i,
  /#[^\n]{0,80}(?:not a robot|verification id)/i,
];

// The page tells the visitor which keys to press or where to paste.
const LURE_KEYS = [
  /(?:\bwin(?:dows)?\b|⊞|❖)[^+\n]{0,25}\+\s*["'“”]?\s*[rx]\b/i,
  /\brun\s+(?:dialog|box|window|prompt)\b/i,
  /\bbo[iî]te\s+de\s+dialogue\s+ex[ée]cuter\b|\bfen[eê]tre\s+ex[ée]cuter\b/i,
  /\bopen\s+(?:the\s+|a\s+)?(?:windows\s+)?(?:terminal|powershell|command\s+prompt|cmd)\b/i,
  /\bouvrez\s+(?:le\s+|l['’]\s*)?(?:terminal|powershell|invite\s+de\s+commandes)\b/i,
  /\b(?:ctrl|control|cmd|command)\s*\+\s*v\b|⌘\s*\+?\s*v\b/i,
  /\b(?:cmd|command)\s*\+\s*space\b|⌘\s*\+?\s*space\b/i,
  /\b(?:file\s+explorer|explorateur\s+de\s+fichiers)\b[^.\n]{0,80}\b(?:address\s+bar|barre\s+d['’]\s*adresse)/i,
];

// Fake CAPTCHA and "paste" wording: weak on its own.
const LURE_CAPTCHA = [
  /\bverify\s+(?:that\s+)?you\s+are\s+(?:a\s+)?human\b/i,
  /\bconfirm\s+(?:that\s+)?you\s+are\s+(?:a\s+)?human\b/i,
  /\bi['’]?\s*a?m\s+not\s+a\s+robot\b/i,
  /\bcaptcha\b/i,
  /\bverification\s+steps\b/i,
  /\bhuman\s+verification\b/i,
  /\bpaste\b/i,
  /\bje\s+ne\s+suis\s+pas\s+un\s+robot\b/i,
  /\bv[ée]rifi(?:ez|er)\s+que\s+vous\s+[êe]tes\s+(?:un\s+)?humain\b/i,
  /\bcollez\b/i,
];

const HIDDEN =
  '[hidden], [style*="display:none"], [style*="display: none"], [style*="visibility:hidden"], [style*="visibility: hidden"], template, textarea';

// Elements that end a line in rendered text; everything else (kbd, span, b…) runs inline.
const BLOCK = new Set(
  "address article aside blockquote body br button dd details dialog div dl dt fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 head header hr html label li main nav ol option p pre script section style summary table tbody td template textarea tfoot th thead title tr ul".split(
    " "
  )
);

/** Text in document order, a newline at each block boundary, so "Win+R" never runs into the next line. */
function textOf(node, out = []) {
  if (node.type === "text") out.push(node.data);
  const block = BLOCK.has(node.name);
  if (block) out.push("\n");
  for (const child of node.children || []) textOf(child, out);
  if (block) out.push("\n");
  return out;
}

/** Earliest match of any pattern: { index, length } or null. */
function firstMatch(text, patterns) {
  let best = null;
  for (const re of patterns) {
    const m = re.exec(text);
    if (m && (!best || m.index < best.index)) best = { index: m.index, length: m[0].length };
  }
  return best;
}

const clean = (s) =>
  s
    // eslint-disable-next-line no-control-regex -- stripping control characters is the point
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, EVIDENCE_MAX);

/** The command from its first token to the closing quote or the end of the line. */
function commandSnippet(text, at) {
  const quote = text[at - 1];
  let end = text.indexOf("\n", at);
  if (end < 0) end = text.length;
  if (quote === '"' || quote === "'" || quote === "`") {
    const close = text.indexOf(quote, at);
    if (close >= 0 && close < end) end = close;
  }
  return clean(text.slice(at, Math.min(end, at + EVIDENCE_MAX * 2)));
}

/** The sentence or line that holds a lure match. */
function lureSnippet(text, m) {
  const from = Math.max(0, m.index - 100);
  const before = text.slice(from, m.index);
  let cut = -1;
  for (const b of before.matchAll(/[.!?](?=\s)|\n/g)) cut = /** @type {number} */ (b.index);
  const start = cut >= 0 ? from + cut + 1 : from;
  const tail = text.slice(m.index + m.length);
  const stop = tail.search(/[.!?](?:\s|$)|\n/);
  const end = m.index + m.length + (stop >= 0 ? stop + 1 : tail.length);
  return clean(text.slice(start, Math.min(end, start + EVIDENCE_MAX)));
}

/**
 * Flag a page that loads a command onto the clipboard and tells the visitor to run it.
 * @param {string} html
 * @returns {{ found: boolean, signals: string[], evidence: string[] }}
 */
function detectClickfix(html) {
  const $ = cheerio.load(html || "");
  const scripts = $("script")
    .filter((_, el) => !$(el).attr("src"))
    .map((_, el) => $(el).text())
    .get();
  const handlers = [];
  const attrValues = [];
  $("*").each((_, el) => {
    for (const [name, value] of Object.entries(/** @type {any} */ (el).attribs || {})) {
      if (name.startsWith("on")) handlers.push(value);
      if (name.startsWith("on") || name.startsWith("data-") || name === "value")
        attrValues.push(value);
    }
  });
  const hidden = $(HIDDEN)
    .map((_, el) => $(el).text())
    .get();

  const codeText = [...scripts, ...handlers].join("\n");
  const commandText = [...scripts, ...attrValues, ...hidden].join("\n");
  const allText = textOf($.root()[0]).join("");

  const copy = firstMatch(codeText, COPY_API);
  const command = firstMatch(commandText, COMMAND);
  const keys = firstMatch(allText, LURE_KEYS);
  const captcha = firstMatch(allText, LURE_CAPTCHA);

  const signals = [];
  if (copy) signals.push("copy_api");
  if (command) signals.push("command");
  if (keys) signals.push("lure_keys");
  if (captcha) signals.push("lure_captcha");

  const found = Boolean(((copy || command) && keys) || (command && captcha));
  const evidence = [];
  if (found) {
    if (command) evidence.push(commandSnippet(commandText, command.index));
    evidence.push(lureSnippet(allText, keys || captcha));
  }
  return { found, signals, evidence: evidence.filter(Boolean) };
}

module.exports = { detectClickfix, EVIDENCE_MAX };
