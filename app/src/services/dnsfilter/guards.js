/**
 * Guards for DNS-filter blocks (spec 2026-11-29-dns-filter-design.md, "Guards"). Pure
 * functions; the service runs them at confirm time, the jobs again at activation, on every push
 * and every night.
 *
 * Same names and meaning as F03's services/blocking/guards.js (Microsoft 365 blocking). The two
 * should become one module once both branches are merged.
 */

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * Suffixes where one more label is still a shared name, not a company's domain. Not the full
 * public suffix list: enough to stop an obvious mistake, the own/partner checks do the rest.
 */
const PUBLIC_SUFFIXES = new Set([
  "com",
  "net",
  "org",
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "co.nz",
  "co.jp",
  "co.za",
  "com.br",
  "com.mx",
  "com.tn",
  "com.tr",
  "co.in",
  "qc.ca",
]);

/**
 * Platforms where many unrelated customers share one parent domain. A block on the parent hits
 * everyone; a block on a tenant may hit the customer's own tenant or a partner's.
 */
const SHARED_PLATFORMS = [
  "onmicrosoft.com",
  "sharepoint.com",
  "office.com",
  "microsoft.com",
  "outlook.com",
  "azurewebsites.net",
  "azureedge.net",
  "windows.net",
  "cloudapp.net",
  "github.io",
  "githubusercontent.com",
  "google.com",
  "googleusercontent.com",
  "appspot.com",
  "web.app",
  "firebaseapp.com",
  "amazonaws.com",
  "cloudfront.net",
  "herokuapp.com",
  "netlify.app",
  "vercel.app",
  "pages.dev",
  "workers.dev",
  "wixsite.com",
  "blogspot.com",
  "wordpress.com",
  "gmail.com",
  "cloudflare.com",
  "umbrella.com",
  "nextdns.io",
];

const MAX_DAYS = 90;
const MAX_WARN_HOURS = 72;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Lowercase ASCII host name with at least one dot, or null. IP addresses are refused. */
function normaliseHost(value) {
  if (typeof value !== "string") return null;
  const h = value.trim().toLowerCase().replace(/\.$/, "");
  if (!h || h.length > 253 || !h.includes(".")) return null;
  const labels = h.split(".");
  if (!labels.every((l) => LABEL.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null; // IPv4 or numeric TLD
  return h;
}

/** True when `host` is `parent` or a subdomain of it. */
function isUnder(host, parent) {
  return host === parent || host.endsWith(`.${parent}`);
}

/**
 * @param {string} host candidate lookalike
 * @param {{ own?: string[], partners?: string[] }} lists the customer's watched and partner domains
 * @returns {{ ok: boolean, reason?: string }}
 */
function checkHost(host, { own = [], partners = [] }) {
  const h = normaliseHost(host);
  if (!h) return { ok: false, reason: "invalid_host" };
  if (PUBLIC_SUFFIXES.has(h)) return { ok: false, reason: "public_suffix" };
  if (SHARED_PLATFORMS.some((p) => isUnder(h, p))) return { ok: false, reason: "shared_platform" };
  for (const d of own) {
    const o = normaliseHost(d);
    if (o && (isUnder(h, o) || isUnder(o, h))) return { ok: false, reason: "own_domain" };
  }
  for (const d of partners) {
    const p = normaliseHost(d);
    if (p && (isUnder(h, p) || isUnder(p, h))) return { ok: false, reason: "partner_domain" };
  }
  return { ok: true };
}

/** Why a host was refused, in words for the page. */
const REASONS = {
  invalid_host: "That is not a domain name we can block.",
  public_suffix: "That is a shared suffix, not one company's domain.",
  shared_platform:
    "That sits on a shared platform (Microsoft 365, cloud hosting, blogs, a DNS filter vendor); a block could hit you or a partner.",
  own_domain: "That is one of your own watched domains, or covers one of them.",
  partner_domain: "That is on your partner list, or covers a partner domain.",
};

const asInt = (v) => (typeof v === "string" && /^\d+$/.test(v.trim()) ? Number(v) : v);

/** Whole days 1 to 90, or null. */
function validDays(v) {
  const n = asInt(v);
  return Number.isInteger(n) && n >= 1 && n <= MAX_DAYS ? n : null;
}

/** Whole hours 0 to 72, or null. */
function validWarnHours(v) {
  const n = asInt(v);
  return Number.isInteger(n) && n >= 0 && n <= MAX_WARN_HOURS ? n : null;
}

/** `from` plus `days` whole days. Throws outside 1 to 90 so no entry is ever open-ended. */
function expiryFrom(from, days) {
  if (validDays(days) === null) throw new Error(`expiry days must be 1 to ${MAX_DAYS}`);
  return new Date(from.getTime() + days * DAY_MS);
}

module.exports = {
  normaliseHost,
  isUnder,
  checkHost,
  validDays,
  validWarnHours,
  expiryFrom,
  REASONS,
  MAX_DAYS,
  MAX_WARN_HOURS,
  SHARED_PLATFORMS,
  PUBLIC_SUFFIXES,
};
