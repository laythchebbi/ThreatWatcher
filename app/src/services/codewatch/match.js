/**
 * Name matching for the code-host and package watch (spec: 2026-11-29-code-package-watch-design).
 * Pure: no I/O. A candidate is a GitHub/GitLab account or repository, or a package name.
 */

const LEVELS = ["low", "medium", "high"];
const FRESH_MS = 30 * 24 * 3600_000;
const RISK_WORDS = new Set([
  "login",
  "signin",
  "auth",
  "oauth",
  "sso",
  "sdk",
  "api",
  "client",
  "secure",
  "security",
  "verify",
  "wallet",
  "pay",
  "payment",
  "support",
  "official",
  "token",
  "account",
]);
const PYPI_PATTERNS = [
  (t) => t,
  (t) => `${t}-sdk`,
  (t) => `${t}-api`,
  (t) => `${t}-client`,
  (t) => `python-${t}`,
  (t) => `py-${t}`,
  (t) => `${t}-py`,
  (t) => `${t}-utils`,
  (t) => `${t}-cli`,
  (t) => `${t}-auth`,
  (t) => `${t}-login`,
];

/** Lowercase; PyPI collapses runs of `-_.` to `-` (PEP 503). */
function normalise(platform, name) {
  const n = String(name || "")
    .trim()
    .toLowerCase();
  return platform === "pypi" ? n.replace(/[-_.]+/g, "-") : n;
}

/** Lowercase letters and digits only: "@Acme-Corp/sdk" → "acmecorpsdk". */
const compact = (name) =>
  String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");

/** Words of a name: split on separators and camel case. */
function tokens(name) {
  return String(name || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** Damerau-Levenshtein (optimal string alignment): a swap of two neighbours is one edit. */
function distance(a, b) {
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1])
        d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[a.length][b.length];
}

/** Edits allowed before two compact names stop being a typo of each other. */
const maxEdits = (s) => (s.length >= 8 ? 2 : 1);

/** One level up, capped at high. */
const bump = (s) => LEVELS[Math.min(LEVELS.indexOf(s) + 1, LEVELS.length - 1)];
const rank = (s) => LEVELS.indexOf(s);

/** The last path segment for repositories ("owner/repo" → "repo"), the name otherwise. */
const ownName = (name) => String(name).split("/").pop() || "";

/** npm scope without the "@": "@acme/sdk" → "acme". */
const npmScope = (name) =>
  String(name).startsWith("@") ? String(name).slice(1).split("/")[0] : "";

function ownedBy(candidate, ownAccounts) {
  const mine = new Set(
    ownAccounts
      .filter((a) => a.platform === candidate.platform)
      .map((a) => String(a.name).toLowerCase())
  );
  if (!mine.size) return false;
  const names = [
    candidate.owner,
    ...(candidate.owners || []),
    candidate.platform === "npm" ? npmScope(candidate.name) : "",
    // an org or group result is itself the account
    candidate.name && !String(candidate.name).includes("/") && candidate.platform !== "npm"
      ? candidate.name
      : "",
  ];
  return names.some((n) => n && mine.has(String(n).toLowerCase()));
}

function ownPackageMatch(candidate, ownPackages) {
  const name = normalise(candidate.platform, candidate.name);
  const c = compact(name);
  let best = null;
  for (const p of ownPackages) {
    const same = p.ecosystem === candidate.platform;
    const own = normalise(p.ecosystem, p.name);
    const o = compact(own);
    if (!o) continue;
    if (same && own === name) return { type: "own" };
    let found = null;
    if (c === o) found = same ? "own_confusable" : "own_elsewhere";
    else if (same && o.length >= 4 && distance(c, o) <= maxEdits(o)) found = "own_typo";
    if (found && (!best || best.type === "own_elsewhere"))
      best = { type: found, ownPackage: p.name, distance: distance(c, o) };
  }
  return best;
}

function brandMatch(candidate, terms) {
  const subject = ownName(candidate.name);
  const c = compact(subject);
  const words = tokens(subject);
  const risky = words.some((w) => RISK_WORDS.has(w));
  /** @type {any} */
  let best = null;
  const order = { exact: 3, typo: 2, contains: 1 };
  for (const { term } of terms) {
    const t = compact(term);
    if (t.length < 4) continue;
    let type = null;
    if (c === t) type = "exact";
    else if (Math.abs(c.length - t.length) <= maxEdits(t) && distance(c, t) <= maxEdits(t))
      type = "typo";
    else if ((t.length >= 5 && c.includes(t)) || words.includes(t)) type = "contains";
    if (type && (!best || order[type] > order[best.type]))
      best = { type, term: t, distance: type === "typo" ? distance(c, t) : 0 };
  }
  if (best) best.severity = best.type === "contains" && !risky ? "low" : "medium";
  return best;
}

/**
 * Match one candidate against the brand terms and the customer's own packages.
 * @param {{ platform: string, name: string, owner?: string, owners?: string[], sourceCreatedAt?: Date|string|null }} candidate
 * @param {{ terms: { term: string }[], ownPackages?: { ecosystem: string, name: string }[], ownAccounts?: { platform: string, name: string }[], now?: Date }} ctx
 * @returns {null | { type: string, term?: string, ownPackage?: string, distance: number, severity: string }}
 */
function matchName(candidate, { terms, ownPackages = [], ownAccounts = [], now = new Date() }) {
  if (!candidate?.name || ownedBy(candidate, ownAccounts)) return null;
  const isPackage = ["npm", "pypi", "nuget"].includes(candidate.platform);
  const own = isPackage ? ownPackageMatch(candidate, ownPackages) : null;
  if (own?.type === "own") return null;
  /** @type {any} */
  let m = null;
  if (own) {
    m = { ...own, severity: own.type === "own_elsewhere" ? "medium" : "high" };
  } else {
    m = brandMatch(candidate, terms);
  }
  if (!m) return null;
  const created = candidate.sourceCreatedAt ? new Date(candidate.sourceCreatedAt) : null;
  if (created && !Number.isNaN(+created) && now.getTime() - created.getTime() < FRESH_MS)
    m.severity = bump(m.severity);
  return m;
}

/** Typo variants of a name: separators dropped, one letter deleted, two neighbours swapped. */
function typoVariants(name) {
  const out = [name.replace(/-/g, "")];
  for (let i = 0; i < name.length; i++) {
    if (name[i] === "-") continue;
    out.push(name.slice(0, i) + name.slice(i + 1));
  }
  for (let i = 0; i < name.length - 1; i++) {
    if (name[i] === "-" || name[i + 1] === "-" || name[i] === name[i + 1]) continue;
    out.push(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2));
  }
  return out;
}

/**
 * Names to probe on PyPI, which has no search API: brand plus common suffixes, then typo
 * variants of the customer's own PyPI packages. Own names are never probed.
 * @returns {string[]}
 */
function pypiCandidates({ terms, ownPackages = [], limit = 60 }) {
  const own = ownPackages
    .filter((p) => p.ecosystem === "pypi")
    .map((p) => normalise("pypi", p.name));
  const ownSet = new Set(own);
  const out = new Set();
  const add = (n) => {
    const v = normalise("pypi", n).replace(/^-+|-+$/g, "");
    if (v.length >= 3 && !ownSet.has(v)) out.add(v);
  };
  for (const { term } of terms) for (const p of PYPI_PATTERNS) add(p(compact(term)));
  for (const name of own) for (const v of typoVariants(name)) add(v);
  return [...out].slice(0, limit);
}

module.exports = {
  normalise,
  compact,
  tokens,
  distance,
  matchName,
  bump,
  rank,
  pypiCandidates,
  RISK_WORDS,
};
