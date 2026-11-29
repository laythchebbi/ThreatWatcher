// Feature #16: the brand as a subdomain of someone else's domain (acme.sso.guide).
// Pure functions over names the CT step already returned; no network.
// Spec: docs/superpowers/specs/2026-11-29-brand-subdomain-design.md
const { parse } = require("tldts");
const { bump, compare } = require("./severity");

/** Category → weight, and the words that put a host in it (spec, "Score"). */
const CATEGORIES = {
  identity: {
    weight: 0.9,
    words: [
      "sso",
      "okta",
      "login",
      "logon",
      "signin",
      "auth",
      "idp",
      "adfs",
      "saml",
      "oauth",
      "mfa",
      "2fa",
      "otp",
      "entra",
      "azuread",
      "onelogin",
      "duo",
      "pingone",
      "password",
      "passwd",
      "myapps",
    ],
  },
  access: {
    weight: 0.8,
    words: [
      "vpn",
      "citrix",
      "remote",
      "rdweb",
      "webmail",
      "owa",
      "outlook",
      "office",
      "office365",
      "o365",
      "m365",
      "microsoft",
      "sharepoint",
      "onedrive",
      "exchange",
      "mail",
    ],
  },
  account: {
    weight: 0.7,
    words: [
      "account",
      "accounts",
      "secure",
      "security",
      "verify",
      "verification",
      "portal",
      "session",
      "billing",
      "invoice",
      "payment",
      "pay",
      "wallet",
      "bank",
      "my",
      "id",
    ],
  },
  support: {
    weight: 0.7,
    words: [
      "support",
      "helpdesk",
      "servicedesk",
      "help",
      "ticket",
      "tickets",
      "desk",
      "it",
      "itsupport",
      "service",
      "services",
      "care",
      "contact",
    ],
  },
  hr: {
    weight: 0.6,
    words: [
      "hr",
      "payroll",
      "careers",
      "jobs",
      "recruit",
      "recruiting",
      "hiring",
      "onboarding",
      "benefits",
      "staff",
      "employee",
      "intranet",
    ],
  },
  hosting: {
    weight: 0.5,
    words: [
      "azurewebsites",
      "herokuapp",
      "netlify",
      "vercel",
      "pages",
      "firebaseapp",
      "web",
      "workers",
      "glitch",
      "repl",
      "ngrok",
      "onrender",
      "github",
      "gitlab",
      "blogspot",
      "wixsite",
      "weebly",
    ],
  },
};
const NO_WORD_SCORE = 0.3;

/** word → category; the first category listing a word wins. */
const CATEGORY_OF = new Map();
for (const [name, { words }] of Object.entries(CATEGORIES)) {
  for (const w of words) if (!CATEGORY_OF.has(w)) CATEGORY_OF.set(w, name);
}
const WORDS = [...CATEGORY_OF.keys()];

/**
 * Services that name a customer's own tenant `<customer>.<service>`; a brand there is
 * most likely the customer's account (spec, "SaaS tenant domains ignored").
 */
const SAAS_TENANT_DOMAINS = [
  "okta.com",
  "oktapreview.com",
  "okta-emea.com",
  "onelogin.com",
  "auth0.com",
  "pingone.com",
  "my.salesforce.com",
  "force.com",
  "sharepoint.com",
  "onmicrosoft.com",
  "atlassian.net",
  "zendesk.com",
  "freshdesk.com",
  "freshservice.com",
  "service-now.com",
  "slack.com",
  "webex.com",
  "zoom.us",
  "box.com",
  "egnyte.com",
  "myworkdayjobs.com",
  "bamboohr.com",
  "statuspage.io",
  "pagerduty.com",
  "cloud.com",
  "kayako.com",
];

const MIN_FORM = 3;

/**
 * DNS forms of the brand terms: runs of spaces and hyphens are one separator (as in
 * `termRegex`), giving a joined form (`acmecorp`) and a hyphenated one (`acme-corp`).
 * @param {string[]} terms
 * @returns {string[]}
 */
function brandForms(terms) {
  const out = new Set();
  for (const raw of terms || []) {
    const parts = String(raw || "")
      .trim()
      .toLowerCase()
      .split(/[-\s]+/)
      .filter(Boolean);
    const joined = parts.join("");
    if (joined.length < MIN_FORM) continue;
    out.add(joined);
    out.add(parts.join("-"));
  }
  return [...out];
}

/**
 * Registered domain (ICANN section of the PSL, private section off) and the labels
 * left of it. Null for IPs and names without a registrable part.
 * @returns {{ registered: string, registeredLabel: string, suffix: string, subLabels: string[] } | null}
 */
function splitHost(host) {
  const p = parse(String(host || "").toLowerCase(), { allowPrivateDomains: false });
  if (p.isIp || !p.domain || !p.domainWithoutSuffix || !p.publicSuffix) return null;
  return {
    registered: p.domain,
    registeredLabel: p.domainWithoutSuffix,
    suffix: p.publicSuffix,
    subLabels: p.subdomain ? p.subdomain.split(".").filter(Boolean) : [],
  };
}

const underDomain = (host, d) => host === d || host.endsWith(`.${d}`);

function isSaasTenant(host) {
  const h = String(host).toLowerCase();
  return SAAS_TENANT_DOMAINS.some((d) => h !== d && underDomain(h, d));
}

/** Known words in one hyphen token: the token itself, or words found inside it. */
function wordsInToken(token) {
  if (CATEGORY_OF.has(token)) return [token];
  const hits = WORDS.filter((w) => {
    if (w.length >= 4) return token.includes(w);
    if (w.length === 3) return token.startsWith(w) || token.endsWith(w);
    return false; // one- and two-letter words only as whole tokens
  });
  // Drop a word that sits inside another hit ("ticket" when "tickets" matched).
  return hits.filter((w) => !hits.some((o) => o !== w && o.includes(w)));
}

/**
 * Score the attacker-chosen parts of a host by the words in them.
 * @param {string[]} parts labels or label remainders, hyphens allowed
 * @returns {{ words: string[], categories: string[], score: number }}
 */
function scoreWords(parts) {
  const words = [];
  for (const part of parts) {
    for (const token of String(part)
      .toLowerCase()
      .split(/[-\d]+/)
      .filter(Boolean)) {
      for (const w of wordsInToken(token)) if (!words.includes(w)) words.push(w);
    }
    // Words with digits ("2fa", "o365", "m365") only as whole hyphen tokens.
    for (const token of String(part).toLowerCase().split("-")) {
      if (/\d/.test(token) && CATEGORY_OF.has(token) && !words.includes(token)) words.push(token);
    }
  }
  const categories = [];
  for (const w of words) {
    const c = CATEGORY_OF.get(w);
    if (!categories.includes(c)) categories.push(c);
  }
  if (!categories.length) return { words, categories, score: NO_WORD_SCORE };
  const top = Math.max(...categories.map((c) => CATEGORIES[c].weight));
  const score = Math.min(1, top + 0.1 * (categories.length - 1));
  return { words, categories, score: Number(score.toFixed(2)) };
}

/**
 * Does one subdomain label carry the brand? Returns what is left of the label (for
 * scoring), or null. Whole hyphen tokens, or the joined form plus a known word.
 */
function matchLabel(label, forms) {
  const tokens = label.split("-");
  for (const form of forms) {
    if (label === form) return [];
    const ft = form.split("-");
    for (let i = 0; i + ft.length <= tokens.length; i++) {
      if (ft.every((t, j) => tokens[i + j] === t))
        return [...tokens.slice(0, i), ...tokens.slice(i + ft.length)];
    }
    if (!form.includes("-")) {
      if (label.startsWith(form) && CATEGORY_OF.has(label.slice(form.length)))
        return [label.slice(form.length)];
      if (label.endsWith(form) && CATEGORY_OF.has(label.slice(0, -form.length)))
        return [label.slice(0, -form.length)];
    }
  }
  return null;
}

/**
 * @param {string[]} names hosts from the CT step (lower case, wildcard stripped)
 * @param {{ brandTerms: string[], ownDomains: string[] }} opts
 * `tenants` (brand on a SaaS tenant domain) and `own` (under one of the owner's domains)
 * are hosts the cycle drops from its certificate candidates.
 * @returns {{ found: Map<string, { registered: string, label: string, words: string[], categories: string[], score: number }>, tenants: Set<string>, own: Set<string> }}
 */
function detectBrandSubdomains(names, { brandTerms, ownDomains = [] }) {
  const forms = brandForms(brandTerms);
  const joined = forms.filter((f) => !f.includes("-"));
  const own = (ownDomains || []).map((d) => String(d).toLowerCase());
  const ownRegistered = new Set(own.map((d) => splitHost(d)?.registered || d));
  const found = new Map();
  const tenants = new Set();
  const ownHosts = new Set();
  if (!forms.length) return { found, tenants, own: ownHosts };

  for (const raw of new Set(names)) {
    const host = String(raw || "")
      .trim()
      .toLowerCase()
      .replace(/^\*\./, "")
      .replace(/\.$/, "");
    const parts = splitHost(host);
    if (!parts) continue;
    if (ownRegistered.has(parts.registered) || own.some((d) => underDomain(host, d))) {
      ownHosts.add(host);
      continue;
    }
    if (!parts.subLabels.length) continue;
    // Brand in the registered label: an ordinary lookalike, handled elsewhere.
    const reg = parts.registeredLabel.replace(/-/g, "");
    if (joined.some((f) => reg.includes(f))) continue;

    let hit = null;
    for (let i = 0; i < parts.subLabels.length && !hit; i++) {
      const rest = matchLabel(parts.subLabels[i], forms);
      if (rest) hit = { index: i, rest };
    }
    if (!hit) continue;
    if (isSaasTenant(host)) {
      tenants.add(host);
      continue;
    }
    const others = parts.subLabels.filter((_, i) => i !== hit.index);
    const scored = scoreWords([
      ...hit.rest,
      ...others,
      parts.registeredLabel,
      ...parts.suffix.split("."),
    ]);
    found.set(host, {
      registered: parts.registered,
      label: parts.subLabels[hit.index],
      ...scored,
    });
  }
  return { found, tenants, own: ownHosts };
}

function findBrandSubdomains(names, opts) {
  return detectBrandSubdomains(names, opts).found;
}

/** low < 0.5 ≤ medium < 0.8 ≤ high; one step up when the host resolves; never above high. */
function severityFor(facts, sighting) {
  let level = facts.score >= 0.8 ? "high" : facts.score >= 0.5 ? "medium" : "low";
  if (sighting.dns?.resolves) level = bump(level);
  return compare(level, "high") > 0 ? "high" : level;
}

/**
 * Attach `brandSubdomain` to the cycle's upserts and raise one `brand_subdomain`
 * event the first time a sighting gets it. Mutates `upserts` and `events`.
 * @param {{ upserts: any[], events: any[], previous: any[], found: Map<string, any>, baseline: boolean }} input
 */
function applyBrandSubdomains({ upserts, events, previous, found, baseline }) {
  if (!found.size) return;
  const prevByName = new Map(previous.map((s) => [s.lookalike, s]));
  for (const u of upserts) {
    const facts = found.get(u.lookalike);
    if (!facts) continue;
    const prev = prevByName.get(u.lookalike);
    const had = Boolean(prev?.brandSubdomain?.registered);
    u.brandSubdomain = facts;
    if (had || u.state === "ignored") continue;
    const severity = severityFor(facts, u);
    if (u.state === "dismissed") {
      const floor = u.dismissedAtSeverity || prev?.dismissedAtSeverity || "low";
      if (compare(severity, floor) <= 0) continue;
      u.state = "open";
    }
    /** @type {{ lookalike: string, registered: string, words: string[], baseline?: boolean }} */
    const payload = { lookalike: u.lookalike, registered: facts.registered, words: facts.words };
    if (baseline) payload.baseline = true;
    events.push({ lookalike: u.lookalike, kind: "brand_subdomain", severity, payload });
    if (compare(severity, u.severity || "low") > 0) u.severity = severity;
  }
}

module.exports = {
  CATEGORIES,
  SAAS_TENANT_DOMAINS,
  brandForms,
  splitHost,
  isSaasTenant,
  scoreWords,
  detectBrandSubdomains,
  findBrandSubdomains,
  applyBrandSubdomains,
};
