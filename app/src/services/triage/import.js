/** Owned and partner domain lists: paste or a file, one domain per line or CSV. */
const { domainToASCII } = require("node:url");

const MAX_ENTRIES = 5000;
const KINDS = ["owned", "partner"];
const KIND_WORDS = new Map([
  ["owned", "owned"],
  ["own", "owned"],
  ["ours", "owned"],
  ["partner", "partner"],
  ["partners", "partner"],
  ["supplier", "partner"],
  ["vendor", "partner"],
]);

const HOST_RE =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * A registrable-looking host from whatever was pasted (URL, email, `*.name`), in punycode,
 * or null.
 * @param {unknown} input
 */
function normDomain(input) {
  let s = String(input ?? "")
    .trim()
    .toLowerCase()
    .replace(/^["']+|["']+$/g, "");
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  s = s.split(/[/?#]/)[0];
  if (s.includes("@")) s = s.slice(s.lastIndexOf("@") + 1);
  s = s.replace(/:\d+$/, "").replace(/^\*\./, "").replace(/^\.+/, "").replace(/\.$/, "");
  if (!s || /\s/.test(s)) return null;
  const ascii = domainToASCII(s);
  return ascii && HOST_RE.test(ascii) ? ascii : null;
}

/**
 * @param {string} text
 * @param {"owned"|"partner"} defaultKind
 * @returns {{ entries: { name: string, kind: string }[], invalid: { line: number, text: string }[],
 *   duplicates: number, truncated: boolean }}
 */
function parseDomainList(text, defaultKind = "owned") {
  const fallback = KINDS.includes(defaultKind) ? defaultKind : "owned";
  const entries = [];
  const seen = new Set();
  const invalid = [];
  let duplicates = 0;
  let truncated = false;
  let first = true;
  const lines = String(text || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    const body = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!body) continue;
    const header = first;
    first = false;
    const cells = body
      .split(/[,;\t]/)
      .map((c) => c.trim().replace(/^["']+|["']+$/g, ""))
      .filter(Boolean);
    let name = null;
    let kind = null;
    for (const cell of cells) {
      const word = KIND_WORDS.get(cell.toLowerCase());
      if (word && !kind) kind = word;
      else if (!name) name = normDomain(cell);
    }
    if (!name) {
      // A header row ("domain,kind") is not an error.
      if (!(header && /\bdomain\b/i.test(body)))
        invalid.push({ line: i + 1, text: raw.slice(0, 120) });
      continue;
    }
    if (seen.has(name)) {
      duplicates++;
      continue;
    }
    if (entries.length >= MAX_ENTRIES) {
      truncated = true;
      break;
    }
    seen.add(name);
    entries.push({ name, kind: kind || fallback });
  }
  return { entries, invalid, duplicates, truncated };
}

module.exports = { normDomain, parseDomainList, KINDS, MAX_ENTRIES };
