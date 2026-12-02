const { domainToUnicode } = require("node:url");

/**
 * @typedef {{ text: string, mark: "same"|"changed"|"added"|"gap" }} Segment
 * @typedef {{ kind: "sub", from: string, to: string }
 *   | { kind: "swap", from: string, to: string }
 *   | { kind: "added", text: string }
 *   | { kind: "missing", text: string }
 *   | { kind: "ending", from: string, to: string }
 *   | { kind: "unlike" }} Change
 */

/** Below this share of our name kept in place, the lookalike is "a different name". */
const UNLIKE_KEPT = 0.5;

const unicodeOf = (host) => {
  const h = String(host || "").toLowerCase();
  return domainToUnicode(h) || h;
};

/** "acme-corp" and ".com": the first label, then the rest compared whole. */
function split(host) {
  const i = host.indexOf(".");
  return i === -1 ? [host, ""] : [host.slice(0, i), host.slice(i)];
}

/**
 * Optimal string alignment (Damerau-Levenshtein, adjacent swaps) between code point
 * arrays. Returns the edit script from start to end.
 * @param {string[]} a ours @param {string[]} b the lookalike
 * @returns {{ op: "same"|"sub"|"ins"|"del"|"swap", a: string, b: string }[]}
 */
function align(a, b) {
  const n = a.length;
  const m = b.length;
  const d = Array.from({ length: n + 1 }, (_, i) =>
    Array.from({ length: m + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= n; i++) {
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1] && cost)
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  /** @type {{ op: "same"|"sub"|"ins"|"del"|"swap", a: string, b: string }[]} */
  const ops = [];
  let i = n;
  let j = m;
  while (i > 0 || j > 0) {
    if (i > 0 && j > 0 && a[i - 1] === b[j - 1] && d[i][j] === d[i - 1][j - 1]) {
      ops.push({ op: "same", a: a[i - 1], b: b[j - 1] });
      i--;
      j--;
    } else if (
      i > 1 &&
      j > 1 &&
      a[i - 1] === b[j - 2] &&
      a[i - 2] === b[j - 1] &&
      d[i][j] === d[i - 2][j - 2] + 1
    ) {
      ops.push({ op: "swap", a: a[i - 2] + a[i - 1], b: b[j - 2] + b[j - 1] });
      i -= 2;
      j -= 2;
    } else if (i > 0 && j > 0 && d[i][j] === d[i - 1][j - 1] + 1) {
      ops.push({ op: "sub", a: a[i - 1], b: b[j - 1] });
      i--;
      j--;
    } else if (i > 0 && d[i][j] === d[i - 1][j] + 1) {
      ops.push({ op: "del", a: a[i - 1], b: "" });
      i--;
    } else {
      ops.push({ op: "ins", a: "", b: b[j - 1] });
      j--;
    }
  }
  return ops.reverse();
}

/** Merge neighbouring segments that carry the same mark. @param {Segment[]} segs */
function merge(segs) {
  /** @type {Segment[]} */
  const out = [];
  for (const s of segs) {
    const last = out[out.length - 1];
    if (last && last.mark === s.mark) last.text += s.text;
    else out.push({ ...s });
  }
  return out;
}

/**
 * Group the edit script into runs: a swap alone; a run of edits holding a substitution is
 * one replacement ("rn" in place of "m"); a run of inserts is added text; of deletes, missing.
 */
function runs(ops) {
  const out = [];
  let cur = null;
  for (const o of ops) {
    if (o.op === "same" || o.op === "swap") {
      if (cur) out.push(cur);
      cur = null;
      out.push({ ops: [o] });
    } else {
      cur ||= { ops: [] };
      cur.ops.push(o);
    }
  }
  if (cur) out.push(cur);
  return out;
}

/**
 * How a lookalike differs from our domain, ready to draw: the two names as marked
 * segments, and the list of changes in reading order.
 * @param {string} real our domain @param {string} fake the lookalike (ASCII or Unicode)
 */
function compareDomains(real, fake) {
  const realU = unicodeOf(real);
  const fakeU = unicodeOf(fake);
  const fakeAscii = String(fake || "").toLowerCase();
  const [rName, rEnd] = split(realU);
  const [fName, fEnd] = split(fakeU);

  /** @type {Segment[]} */ const realSegs = [];
  /** @type {Segment[]} */ const fakeSegs = [];
  /** @type {Change[]} */ const changes = [];

  const ops = align(Array.from(rName), Array.from(fName));
  const kept = ops.filter((o) => o.op === "same").length;
  const rLen = Array.from(rName).length;
  if (rName !== fName && kept < UNLIKE_KEPT * rLen) {
    realSegs.push({ text: rName, mark: "same" });
    fakeSegs.push({ text: fName, mark: "changed" });
    changes.push({ kind: "unlike" });
  } else {
    for (const run of runs(ops)) {
      const [first] = run.ops;
      if (first.op === "same") {
        realSegs.push({ text: first.a, mark: "same" });
        fakeSegs.push({ text: first.b, mark: "same" });
      } else if (first.op === "swap") {
        realSegs.push({ text: first.a, mark: "changed" });
        fakeSegs.push({ text: first.b, mark: "changed" });
        changes.push({ kind: "swap", from: first.a, to: first.b });
      } else {
        const from = run.ops.map((o) => o.a).join("");
        const to = run.ops.map((o) => o.b).join("");
        if (from) realSegs.push({ text: from, mark: "changed" });
        if (run.ops.some((o) => o.op === "sub")) {
          fakeSegs.push({ text: to, mark: "changed" });
          changes.push({ kind: "sub", from, to });
        } else if (to) {
          fakeSegs.push({ text: to, mark: "added" });
          changes.push({ kind: "added", text: to });
        } else {
          fakeSegs.push({ text: "", mark: "gap" });
          changes.push({ kind: "missing", text: from });
        }
      }
    }
  }

  const endMark = rEnd === fEnd ? "same" : "changed";
  if (rEnd) realSegs.push({ text: rEnd, mark: endMark });
  if (fEnd) fakeSegs.push({ text: fEnd, mark: endMark });
  if (endMark === "changed") changes.push({ kind: "ending", from: rEnd, to: fEnd });

  return {
    real: merge(realSegs),
    fake: merge(fakeSegs),
    changes,
    unicode: fakeU,
    punycode: fakeAscii.split(".").some((l) => l.startsWith("xn--")) ? fakeAscii : null,
  };
}

module.exports = { compareDomains, align };
