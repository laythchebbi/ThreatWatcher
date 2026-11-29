const { domainToASCII, domainToUnicode } = require("node:url");
const stringSimilarity = require("string-similarity");
const logger = require("../logger");
const { splitDomain } = require("./watch/permute");
const PHISHING_TLDS = require("../../data/phishing-tlds.json");

/**
 * Defensive registration advisor (feature 14, spec 2026-11-29-registration-advisor-design.md).
 * Ranks permutations nobody has registered yet and explains each pick. Pure functions apart
 * from the AI-name sources; no live lookups.
 */

const WEIGHTS = { name: 60, tld: 30, ai: 10 };
// A combosquat holds the exact brand, so it scores high, but below a name that reads as it.
const COMBO_STRENGTH = 0.8;
const HIGH_RISK = 65;
const DEFAULT_LIMIT = 10;
const MAX_AI_NAMES = 200;

// The generator's words plus the ones feature 9 adds; kept here so the two branches merge apart.
const LURE_WORDS = new Set([
  "login",
  "secure",
  "support",
  "verify",
  "account",
  "portal",
  "my",
  "mail",
  "help",
  "id",
  "sso",
  "okta",
  "myapps",
  "helpdesk",
  "servicedesk",
  "ticket",
  "vpn",
  "hr",
  "careers",
  "jobs",
  "recruit",
  "onboarding",
  "payroll",
]);

// Public suffixes with two parts that customers are likely to hold; the rest count as one label.
const TWO_PART = new Set([
  "co.uk",
  "org.uk",
  "me.uk",
  "ltd.uk",
  "plc.uk",
  "ac.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "co.za",
  "co.in",
  "co.kr",
  "co.il",
  "com.br",
  "com.mx",
  "com.cn",
  "com.tr",
  "com.sg",
  "com.hk",
]);

// Letters from other scripts that render like Latin ones.
const SCRIPT_LOOKALIKES = {
  а: ["a", "Cyrillic"],
  е: ["e", "Cyrillic"],
  о: ["o", "Cyrillic"],
  р: ["p", "Cyrillic"],
  с: ["c", "Cyrillic"],
  у: ["y", "Cyrillic"],
  х: ["x", "Cyrillic"],
  і: ["i", "Cyrillic"],
  ј: ["j", "Cyrillic"],
  ѕ: ["s", "Cyrillic"],
  ԁ: ["d", "Cyrillic"],
  һ: ["h", "Cyrillic"],
  α: ["a", "Greek"],
  ε: ["e", "Greek"],
  ι: ["i", "Greek"],
  κ: ["k", "Greek"],
  ν: ["v", "Greek"],
  ο: ["o", "Greek"],
  ρ: ["p", "Greek"],
  τ: ["t", "Greek"],
  υ: ["u", "Greek"],
  χ: ["x", "Greek"],
  ı: ["i", "dotless"],
};

// Latin sequences that read as another letter, longest first.
const PAIRS = [
  ["rn", "m"],
  ["vv", "w"],
  ["cl", "d"],
];
const DIGITS = { 0: ["o", "0 for o"], 1: ["l", "1 for l or i"], 5: ["s", "5 for s"] };

/**
 * Fold a label onto what it looks like: Unicode form, other-script lookalikes, accents,
 * letter pairs and digits. `swaps` names every substitution, in the order applied.
 * @param {string} label
 * @returns {{ skeleton: string, swaps: string[] }}
 */
function fold(label) {
  const swaps = [];
  let s = String(label || "").toLowerCase();
  if (s.startsWith("xn--")) s = domainToUnicode(s) || s;
  let out = "";
  for (const ch of s) {
    const look = SCRIPT_LOOKALIKES[ch];
    if (look) {
      swaps.push(`${look[1]} ${ch} for ${look[0]}`);
      out += look[0];
      continue;
    }
    const bare = ch.normalize("NFD").replace(/\p{M}/gu, "");
    if (bare !== ch && bare.length === 1) {
      swaps.push(`${ch} for ${bare}`);
      out += bare;
      continue;
    }
    out += ch;
  }
  for (const [pair, letter] of PAIRS) {
    const n = out.split(pair).length - 1;
    for (let i = 0; i < n; i++) swaps.push(`${pair} for ${letter}`);
    out = out.split(pair).join(letter);
  }
  let skeleton = "";
  for (const ch of out) {
    const d = DIGITS[ch];
    if (d) {
      swaps.push(d[1]);
      skeleton += d[0];
    } else skeleton += ch === "i" ? "l" : ch;
  }
  return { skeleton, swaps };
}

/**
 * The name someone would buy: last two labels, or three under a two-part suffix.
 * Accepts a URL or a bare host; returns null for anything that is not a domain.
 * @param {string} input
 * @returns {string | null}
 */
function registrable(input) {
  let host = String(input || "").trim();
  if (!host) return null;
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname;
    } catch {
      return null;
    }
  } else host = host.split(/[/?#]/)[0];
  host = domainToASCII(host.toLowerCase().replace(/\.$/, ""));
  if (!host) return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) return null;
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$/.test(labels[labels.length - 1])) return null;
  const lastTwo = labels.slice(-2).join(".");
  const keep = TWO_PART.has(lastTwo) && labels.length >= 3 ? 3 : 2;
  return labels.slice(-keep).join(".");
}

/**
 * How likely an attacker is to pick this TLD for the brand.
 * @param {string} tld  the candidate's suffix ("com", "co.uk")
 * @param {string} ownTld  the protected domain's suffix
 * @param {{ byCount: string[], byScore: string[], period: string }} data
 * @returns {{ value: number, reason: string | null }}
 */
function tldRisk(tld, ownTld, data = PHISHING_TLDS) {
  if (tld === ownTld) return { value: 1, reason: `same TLD as your domain (.${tld})` };
  if (tld === "com") return { value: 1, reason: ".com, the TLD people type without thinking" };
  const last = tld.split(".").pop();
  if (data.byCount.includes(last))
    return {
      value: 0.8,
      reason: `.${last} is among the 20 TLDs with the most phishing domains (${data.period})`,
    };
  if (data.byScore.includes(last))
    return {
      value: 0.7,
      reason: `.${last} is among the 20 TLDs with the highest phishing domain score (${data.period})`,
    };
  return { value: 0.3, reason: null };
}

/**
 * The lure word when the label is the brand joined to one ("acme-login", "loginacme").
 * @returns {string | null}
 */
function comboWord(label, brandLabel) {
  const flat = String(label).replace(/-/g, "");
  const brand = String(brandLabel).replace(/-/g, "");
  if (!brand || flat === brand) return null;
  let rest = null;
  if (flat.startsWith(brand)) rest = flat.slice(brand.length);
  else if (flat.endsWith(brand)) rest = flat.slice(0, flat.length - brand.length);
  return rest && LURE_WORDS.has(rest) ? rest : null;
}

/**
 * Names the watch has evidence for: they resolve or did, have RDAP, a certificate or a page,
 * or are the customer's own (defensive or ignored). Anything else is "not seen registered".
 * @param {object[]} sightings
 * @returns {Set<string>}
 */
function registeredNames(sightings) {
  const out = new Set();
  for (const s of sightings || []) {
    const seen =
      s.dns?.resolves ||
      s.inactive ||
      s.rdap?.registeredAt ||
      s.rdap?.fetchedAt ||
      s.rdap?.defensive ||
      s.cert?.firstIssuedAt ||
      typeof s.http?.status === "number" ||
      s.state === "ignored";
    if (seen) out.add(s.lookalike);
  }
  return out;
}

const round2 = (n) => Math.round(n * 100) / 100;

/**
 * Score one unregistered name. The name factor is the strongest of: reads the same as the
 * brand (1), the brand plus a lure word (COMBO_STRENGTH), or a typo, scored as the square of
 * the Dice similarity so near misses stay well below true lookalikes.
 * @returns {{ score: number, highRisk: boolean, reasons: string[] }}
 */
function scoreName(name, ctx) {
  const { label, tld } = splitDomain(name);
  const reasons = [];
  const f = fold(label);
  const word = comboWord(label, ctx.brandLabel);
  let strength;
  let foldMatch = false;
  if (label === ctx.brandLabel) {
    strength = 1;
    reasons.push(`same name under .${tld}`);
  } else if (f.skeleton === ctx.brandFold.skeleton) {
    strength = 1;
    foldMatch = true;
    const own = [...ctx.brandFold.swaps];
    const extra = f.swaps.filter((sw) => {
      const i = own.indexOf(sw);
      if (i === -1) return true;
      own.splice(i, 1);
      return false;
    });
    reasons.push(
      `reads as ${ctx.brandLabel}${extra.length ? ` (${[...new Set(extra)].join(", ")})` : ""}`
    );
  } else if (word) {
    strength = COMBO_STRENGTH;
    reasons.push(`brand plus the lure word "${word}"`);
  } else {
    const dice = round2(stringSimilarity.compareTwoStrings(ctx.brandFold.skeleton, f.skeleton));
    strength = dice * dice;
    if (dice >= 0.75)
      reasons.push(`one or two keystrokes from ${ctx.brandLabel} (similarity ${dice})`);
  }
  const t = tldRisk(tld, ctx.ownTld, ctx.data);
  if (t.reason) reasons.push(t.reason);
  const ai = ctx.aiSet.has(name);
  if (ai) reasons.push("an AI assistant named it as a site for your brand");
  const score = Math.round(WEIGHTS.name * strength + WEIGHTS.tld * t.value + (ai ? WEIGHTS.ai : 0));
  return { score, highRisk: score >= HIGH_RISK || foldMatch || ai, reasons };
}

/**
 * Rank the unregistered names among the permutations and the AI-invented names.
 * @param {{
 *   domain: { name: string },
 *   candidates: string[],
 *   aiNames?: string[],
 *   registered: Set<string>,
 *   data?: { byCount: string[], byScore: string[], period: string },
 *   limit?: number,
 * }} input
 */
function rankCandidates({
  domain,
  candidates,
  aiNames = [],
  registered,
  data = PHISHING_TLDS,
  limit = DEFAULT_LIMIT,
}) {
  const self = String(domain.name).toLowerCase();
  const { label: brandLabel, tld: ownTld } = splitDomain(self);
  const permuted = new Set();
  for (const c of candidates || []) {
    const r = registrable(c);
    if (r && r !== self) permuted.add(r);
  }
  const aiSet = new Set();
  for (const n of aiNames.slice(0, MAX_AI_NAMES)) {
    const r = registrable(n);
    if (r && r !== self) aiSet.add(r);
  }
  const all = new Set([...permuted, ...aiSet]);
  const ctx = { brandLabel, brandFold: fold(brandLabel), ownTld, data, aiSet };
  const ranked = [];
  let excluded = 0;
  for (const name of all) {
    if (registered.has(name)) {
      excluded++;
      continue;
    }
    const s = scoreName(name, ctx);
    if (!s.highRisk) continue;
    const unicode = domainToUnicode(name);
    ranked.push({
      name,
      unicode: unicode && unicode !== name ? unicode : "",
      idn: name.split(".").some((l) => l.startsWith("xn--")),
      score: s.score,
      reasons: s.reasons,
      ai: aiSet.has(name),
      checked: permuted.has(name),
    });
  }
  ranked.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  return {
    picks: ranked.slice(0, limit),
    highRisk: ranked.length,
    considered: all.size,
    excluded,
  };
}

/** @type {((domain: { name: string }) => string[] | Promise<string[]>)[]} */
const sources = [];

/**
 * Feature 13 (AI-assistant brand watch) registers its unregistered names here.
 * @param {(domain: { name: string }) => string[] | Promise<string[]>} fn
 */
function registerAiNameSource(fn) {
  if (!sources.includes(fn)) sources.push(fn);
}

/** Names from every registered source, de-duplicated; a failing source is logged and skipped. */
async function collectAiNames(domain) {
  const settled = await Promise.allSettled(sources.map(async (fn) => fn(domain)));
  const out = new Set();
  for (const r of settled) {
    if (r.status === "rejected") {
      logger.warn(
        { err: { message: r.reason?.message }, domain: domain.name },
        "ai name source failed"
      );
      continue;
    }
    for (const n of Array.isArray(r.value) ? r.value : []) if (typeof n === "string") out.add(n);
  }
  return [...out].slice(0, MAX_AI_NAMES);
}

function _resetSources() {
  sources.length = 0;
}

module.exports = {
  fold,
  registrable,
  tldRisk,
  comboWord,
  registeredNames,
  rankCandidates,
  registerAiNameSource,
  collectAiNames,
  _resetSources,
  PHISHING_TLDS,
  WEIGHTS,
  COMBO_STRENGTH,
  HIGH_RISK,
};
