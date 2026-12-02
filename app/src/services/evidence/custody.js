const crypto = require("node:crypto");

/**
 * Hash-chained custody log. Each line is
 *   seq <TAB> time <TAB> actor <TAB> action <TAB> detail <TAB> prev <TAB> hash
 * where hash = SHA-256 of the first six fields joined by TAB, and prev is the hash of the
 * line before (64 zeros for the first). Changing, inserting or removing a line breaks it.
 */

const GENESIS = "0".repeat(64);
const flat = (v) =>
  String(v ?? "")
    .replace(/[\t\r\n]+/g, " ")
    .trim();

/** @param {{ seq: number, at: string, actor: string, action: string, detail: string, prev: string }} e */
const hashOf = (e) =>
  crypto
    .createHash("sha256")
    .update([e.seq, e.at, e.actor, e.action, e.detail, e.prev].join("\t"))
    .digest("hex");

/**
 * Next entry after `entries` (pure: returns a new array).
 * @param {any[]} entries
 * @param {{ at: Date, actor: string, action: string, detail?: string }} e
 */
function append(entries, { at, actor, action, detail = "" }) {
  const last = entries[entries.length - 1];
  const entry = {
    seq: entries.length + 1,
    at: at.toISOString(),
    actor: flat(actor),
    action: flat(action),
    detail: flat(detail),
    prev: last ? last.hash : GENESIS,
  };
  return [...entries, { ...entry, hash: hashOf(entry) }];
}

const HEADER = [
  "# Threat Watcher custody log",
  "# Columns: seq, time (UTC), actor, action, detail, previous line hash, this line hash.",
  "# This line hash = SHA-256 of the first six columns joined by TAB characters.",
  "# Previous line hash of line 1 = 64 zeros. Lines starting with # are not part of the chain.",
];

function render(entries) {
  return `${[...HEADER, ...entries.map((e) => [e.seq, e.at, e.actor, e.action, e.detail, e.prev, e.hash].join("\t"))].join("\n")}\n`;
}

/** @returns {{ ok: boolean, lines: number, brokenAt?: number }} brokenAt = seq of the first bad line */
function verify(text) {
  const lines = text.split("\n").filter((l) => l && !l.startsWith("#"));
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    const [seq, at, actor, action, detail, p, hash] = lines[i].split("\t");
    const e = { seq: Number(seq), at, actor, action, detail, prev: p };
    if (e.seq !== i + 1 || p !== prev || hashOf(e) !== hash)
      return { ok: false, lines: lines.length, brokenAt: i + 1 };
    prev = hash;
  }
  return { ok: true, lines: lines.length };
}

module.exports = { append, render, verify, GENESIS, hashOf };
