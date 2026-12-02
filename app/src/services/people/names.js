// Name normalisation and matching for the executive name watch (spec 2026-11-29-exec-name-watch).
// Pure: no I/O, no logging. Variants are rebuilt from the stored names on every run.
const path = require("node:path");
const fs = require("node:fs");

const COMMON = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../../../data/people/common-names.json"), "utf8")
);
const MIN_SUBSTRING = 8; // shorter compact names must sit on label token boundaries
const MAX_CANDIDATES = 60;
const NAME_TLDS = ["com", "ca", "net", "org", "io", "co"];
const BRAND_TLDS = ["com", "ca"];

const SPECIAL = {
  ß: "ss",
  æ: "ae",
  œ: "oe",
  ø: "o",
  ł: "l",
  đ: "d",
  ð: "d",
  þ: "th",
  ı: "i",
};
const APOSTROPHES = new Set(["'", "’", "‘", "`", "´", "ʼ"]);

/** One character folded: accents stripped, ligatures spelled out, lowercase. */
function foldChar(ch) {
  if (APOSTROPHES.has(ch)) return "";
  const lower = ch.toLowerCase();
  if (SPECIAL[lower]) return SPECIAL[lower];
  return lower.normalize("NFKD").replace(/\p{M}/gu, "");
}

/**
 * Fold `text` and keep, for every output character, the index of the input character it came from.
 * @param {string} input
 * @returns {{ text: string, map: number[] }}
 */
function foldWithMap(input) {
  const src = String(input ?? "");
  let text = "";
  const map = [];
  let i = 0;
  for (const ch of src) {
    const f = foldChar(ch);
    for (let k = 0; k < f.length; k++) map.push(i);
    text += f;
    i += ch.length;
  }
  return { text, map };
}

/** @param {string} s */
const fold = (s) => foldWithMap(s).text;

/** Spelling key of a folded word: "ph" reads "f", doubled letters collapse. */
function spellKey(word) {
  return String(word)
    .replace(/ph/g, "f")
    .replace(/([a-z])\1+/g, "$1");
}

/** Folded words of a name ("Haddad-Lévesque" → ["haddad", "levesque"]). */
const words = (s) =>
  fold(s)
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

// Same-person first names. Each group is matched by spelling key.
const FIRST_NAME_GROUPS = [
  ["michael", "mike", "mick", "mikael", "mickael", "micheal"],
  ["robert", "bob", "rob", "bobby", "robbie", "bert"],
  ["william", "bill", "will", "billy", "liam"],
  ["richard", "rick", "dick", "rich", "ricky"],
  ["james", "jim", "jimmy", "jamie"],
  ["john", "johnny", "jon", "jack"],
  ["joseph", "joe", "joey"],
  ["thomas", "tom", "tommy"],
  ["charles", "charlie", "chuck"],
  ["christopher", "chris", "kristopher"],
  ["daniel", "dan", "danny"],
  ["david", "dave"],
  ["edward", "ed", "eddie", "ted"],
  ["anthony", "tony", "antony"],
  ["andrew", "andy", "drew"],
  ["matthew", "matt"],
  ["nicholas", "nick", "nicolas"],
  ["steven", "stephen", "steve"],
  ["peter", "pete"],
  ["alexander", "alexandre", "alex", "alejandro", "aleksandr", "sasha"],
  ["alexandra", "alex", "sasha"],
  ["elizabeth", "liz", "beth", "betty", "eliza", "lisa", "elisabeth"],
  ["katherine", "catherine", "kathryn", "kate", "katie", "cathy", "kathy", "katharine"],
  ["margaret", "maggie", "meg", "peggy"],
  ["jennifer", "jen", "jenny"],
  ["patricia", "pat", "patty", "tricia"],
  ["patrick", "pat", "paddy"],
  ["susan", "sue", "suzanne", "susanne"],
  ["deborah", "debra", "debbie", "deb"],
  ["mohamed", "mohammed", "muhammad", "muhammed", "mohammad", "mohamad", "mehmet"],
  ["ahmed", "ahmad"],
  ["youssef", "yousef", "youcef", "yusuf", "joseph"],
  ["stephane", "stefan", "stephan", "steven"],
  ["francois", "frank", "francis", "franco"],
  ["guillaume", "william"],
  ["jacques", "jack", "james"],
  ["philippe", "philip", "phil", "felipe", "filip"],
  ["frederic", "fred", "frederick"],
  ["benjamin", "ben"],
  ["samuel", "sam"],
  ["samantha", "sam"],
  ["sebastien", "sebastian", "seb"],
  ["mathieu", "matthieu", "matthew"],
];
const GROUP_BY_KEY = new Map();
for (const group of FIRST_NAME_GROUPS) {
  const keys = group.map(spellKey);
  for (const k of keys) {
    const set = GROUP_BY_KEY.get(k) || new Set([k]);
    for (const other of keys) set.add(other);
    GROUP_BY_KEY.set(k, set);
  }
}

const COMMON_SURNAMES = new Set(COMMON.surnames.map(spellKey));
const COMMON_FIRST = new Set(COMMON.firstNames.map(spellKey));

/** @param {{ firstName: string, lastName: string }} p */
function isCommon(p) {
  const first = words(p.firstName);
  const last = words(p.lastName);
  if ((first.join("") + last.join("")).length < MIN_SUBSTRING) return true;
  return COMMON_FIRST.has(spellKey(first.join(""))) && COMMON_SURNAMES.has(spellKey(last.join("")));
}

/**
 * @typedef {{ seq: string[], kind: "full"|"alias"|"reversed"|"initial", compact: string }} Variant
 * @typedef {{ id?: any, common: boolean, first: string[], last: string[], aliases: string[][], variants: Variant[], redact: string[] }} Matcher
 */

/**
 * Everything needed to match one person. Input names are as the user typed them.
 * @param {{ _id?: any, firstName: string, lastName: string, otherNames?: string[], common?: boolean }} p
 * @returns {Matcher}
 */
function buildMatcher(p) {
  const first = words(p.firstName);
  const last = words(p.lastName);
  const aliases = (p.otherNames || []).map(words).filter((w) => w.length);
  const firstKeys =
    first.length === 1 && GROUP_BY_KEY.has(spellKey(first[0]))
      ? [...GROUP_BY_KEY.get(spellKey(first[0]))].map((k) => [k])
      : [first.map(spellKey)];
  const lastKeys = last.map(spellKey);
  /** @type {Variant[]} */
  const variants = [];
  const add = (seq, kind) => variants.push({ seq, kind, compact: spellKey(seq.join("")) });
  for (const f of firstKeys) add([...f, ...lastKeys], "full");
  for (const a of aliases) add(a.map(spellKey), "alias");
  for (const f of firstKeys) add([...lastKeys, ...f], "reversed");
  const initials = [...new Set(firstKeys.map((f) => f[0][0]))];
  for (const i of initials) add([i, ...lastKeys], "initial");

  const redact = new Set();
  for (const w of [...first, ...last, ...aliases.flat()]) if (w.length >= 3) redact.add(w);
  for (const f of firstKeys) for (const w of f) if (w.length >= 3) redact.add(w);
  for (const v of variants) {
    if (v.kind === "initial") continue;
    redact.add(v.compact);
    for (const w of v.seq) if (w.length >= 3) redact.add(w);
  }
  redact.add(first.join("") + last.join(""));
  redact.add(last.join("") + first.join(""));
  for (const a of aliases) redact.add(a.join(""));
  return {
    id: p._id,
    common: Boolean(p.common) || isCommon(p),
    first,
    last,
    aliases,
    variants,
    redact: [...redact].filter(Boolean).sort((a, b) => b.length - a.length),
  };
}

/**
 * The account's brand: labels of its domains and its custom terms.
 * @param {string[]} domainNames @param {string[]} [terms]
 * @returns {{ compacts: string[], seqs: string[][], domains: string[] }}
 */
function brandKeys(domainNames, terms = []) {
  const compacts = new Set();
  const seqs = [];
  const domains = [];
  for (const d of domainNames) {
    const name = fold(d);
    domains.push(name);
    const label = name.split(".")[0];
    const w = label.split(/[^a-z0-9]+/).filter(Boolean);
    if (w.join("").length >= 3) {
      compacts.add(w.join(""));
      seqs.push(w.map(spellKey));
    }
  }
  for (const t of terms) {
    const w = words(t);
    if (w.join("").length < 3) continue;
    compacts.add(w.join(""));
    seqs.push(w.map(spellKey));
  }
  return { compacts: [...compacts], seqs, domains };
}

const EMPTY_BRAND = { compacts: [], seqs: [], domains: [] };
/** @param {any} b */
const asBrand = (b) => (b && !Array.isArray(b) ? b : EMPTY_BRAND);

/** Labels of a host without the last one (the TLD), unless it is a bare label. */
function hostLabels(host) {
  const labels = fold(host).split(".").filter(Boolean);
  return labels.length > 1 ? labels.slice(0, -1) : labels;
}

/**
 * Does a domain name carry the person's name?
 * @param {string} host @param {Matcher} m @param {any} [brand]
 * @returns {{ variant: Variant["kind"], brand: boolean } | null}
 */
function matchDomain(host, m, brand) {
  const b = asBrand(brand);
  const labels = hostLabels(host);
  const compact = spellKey(labels.join("").replace(/[^a-z0-9]/g, ""));
  const tokens = labels
    .join(".")
    .split(/[^a-z]+/)
    .filter(Boolean);
  const windows = new Set();
  for (let i = 0; i < tokens.length; i++) {
    let joined = "";
    for (let j = i; j < tokens.length && j < i + 6; j++) {
      joined += tokens[j];
      windows.add(spellKey(joined));
    }
  }
  for (const v of m.variants) {
    const hit =
      v.kind !== "initial" && v.compact.length >= MIN_SUBSTRING
        ? compact.includes(v.compact)
        : windows.has(v.compact);
    if (!hit) continue;
    const hasBrand = b.compacts.some((c) => compact.includes(spellKey(c)));
    return { variant: v.kind, brand: hasBrand };
  }
  return null;
}

/** Folded tokens of a text with their spans in the folded string. */
function tokenize(folded) {
  const out = [];
  const re = /[a-z0-9]+/g;
  let mt;
  while ((mt = re.exec(folded)))
    out.push({ key: spellKey(mt[0]), start: mt.index, end: re.lastIndex });
  return out;
}

function seqAt(tokens, i, seq) {
  if (i + seq.length > tokens.length) return false;
  for (let k = 0; k < seq.length; k++) if (tokens[i + k].key !== seq[k]) return false;
  return true;
}

/** Brand words or a brand domain anywhere in the text. */
function textHasBrand(folded, tokens, b) {
  if (b.domains.some((d) => folded.includes(d))) return true;
  for (let i = 0; i < tokens.length; i++) if (b.seqs.some((s) => seqAt(tokens, i, s))) return true;
  return false;
}

/**
 * First mention of the person in a text, with its span in the original text.
 * "First M. Last" counts as the full name.
 * @param {string} text @param {Matcher} m @param {any} [brand]
 * @returns {{ variant: Variant["kind"], brand: boolean, start: number, end: number } | null}
 */
function matchText(text, m, brand) {
  const b = asBrand(brand);
  const { text: folded, map } = foldWithMap(text);
  const tokens = tokenize(folded);
  const fulls = m.variants.filter((v) => v.kind === "full");
  for (const kind of ["full", "alias", "reversed", "initial"]) {
    for (const v of m.variants.filter((x) => x.kind === kind)) {
      for (let i = 0; i < tokens.length; i++) {
        let len = 0;
        if (seqAt(tokens, i, v.seq)) len = v.seq.length;
        else if (kind === "full") {
          // middle initial between first and last
          const firstLen = v.seq.length - m.last.length;
          const head = v.seq.slice(0, firstLen);
          const tail = v.seq.slice(firstLen);
          if (
            firstLen > 0 &&
            seqAt(tokens, i, head) &&
            tokens[i + firstLen]?.key.length === 1 &&
            seqAt(tokens, i + firstLen + 1, tail)
          )
            len = v.seq.length + 1;
        }
        if (!len) continue;
        if (kind === "initial" && i > 0 && fulls.some((f) => tokens[i - 1].key === f.seq[0]))
          continue; // "Nadia N. Haddad" is a full-name hit handled above, not an initial
        const startFold = tokens[i].start;
        const endFold = tokens[i + len - 1].end;
        return {
          variant: /** @type {Variant["kind"]} */ (kind),
          brand: textHasBrand(folded, tokens, b),
          start: map[startFold],
          end: map[endFold - 1] + 1,
        };
      }
    }
  }
  return null;
}

/** Flood control: common names and initials only count next to the brand. */
function accepted(match, m) {
  if (!match) return false;
  if (m.common || match.variant === "initial") return match.brand;
  return true;
}

/** Domains to check in DNS for a person (registration source). */
function registrationCandidates(m, brand) {
  const b = asBrand(brand);
  const f = m.first.join("");
  const l = m.last.join("");
  const out = new Set();
  const labels = m.common ? [] : [`${f}${l}`, `${f}-${l}`, `${l}${f}`];
  for (const a of m.common ? [] : m.aliases) labels.push(a.join(""));
  for (const label of labels) for (const t of NAME_TLDS) out.add(`${label}.${t}`);
  for (const c of b.compacts.slice(0, 3)) {
    for (const t of BRAND_TLDS) {
      out.add(`${f}${l}-${c}.${t}`);
      out.add(`${c}-${f}${l}.${t}`);
    }
  }
  return [...out].filter((d) => /^[a-z0-9-]{1,63}\.[a-z]+$/.test(d)).slice(0, MAX_CANDIDATES);
}

/** Folded text with every form of the person's name replaced, for log lines. */
function redactNames(text, m) {
  let out = fold(text);
  for (const w of m.redact) out = out.split(w).join("[name]");
  return out;
}

module.exports = {
  fold,
  foldWithMap,
  spellKey,
  words,
  isCommon,
  buildMatcher,
  brandKeys,
  matchDomain,
  matchText,
  accepted,
  registrationCandidates,
  redactNames,
  MIN_SUBSTRING,
};
