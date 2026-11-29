const dnsPromises = require("node:dns/promises");

const MAX_CERTS = 100;

/**
 * Issuer organisation (the DN's O=, or Cert Spotter's friendly name) → CAA identifiers
 * the CA accepts. Only used for crt.sh rows, which carry no caa_domains. Erring towards
 * more identifiers per CA means fewer alerts, never false ones; a CA missing here is not
 * judged at all.
 */
/** @type {[RegExp, string[]][]} */
const ISSUER_CAA = [
  [/^let'?s encrypt/, ["letsencrypt.org"]],
  [/^google trust services/, ["pki.goog"]],
  [
    /^digicert/,
    [
      "digicert.com",
      "symantec.com",
      "geotrust.com",
      "rapidssl.com",
      "thawte.com",
      "digicert.ne.jp",
    ],
  ],
  [/^(sectigo|comodo)/, ["sectigo.com", "comodoca.com", "comodo.com", "usertrust.com"]],
  [/^amazon/, ["amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com"]],
  [/^globalsign/, ["globalsign.com"]],
  [/^(godaddy|starfield)/, ["godaddy.com", "starfieldtech.com"]],
  [/^entrust/, ["entrust.net", "affirmtrust.com"]],
  [/^ssl corp/, ["ssl.com"]],
  [/^buypass/, ["buypass.com", "buypass.no"]],
];

/** "letsencrypt.org; validationmethods=dns-01" → "letsencrypt.org"; ";" → "". */
const caaIdentifier = (value) => String(value).split(";")[0].trim().toLowerCase();

/**
 * The CAA set that governs `name` (RFC 8659 §3): the first of name, parent, … up to the
 * zone apex that has CAA records. `at: null` when none has any. null when a lookup failed
 * for another reason, so a resolver hiccup is never read as "any CA may issue".
 * @returns {Promise<{ at: string | null, issue: string[], issuewild: string[] } | null>}
 */
async function relevantCaa(name, zone, { resolver = dnsPromises, cache = new Map() } = {}) {
  let cur = String(name).toLowerCase().replace(/^\*\./, "");
  for (;;) {
    let records = cache.get(cur);
    if (records === undefined) {
      try {
        records = await resolver.resolveCaa(cur);
      } catch (err) {
        records = ["ENODATA", "ENOTFOUND"].includes(err?.code) ? [] : null;
      }
      cache.set(cur, records);
    }
    if (records === null) return null;
    const issue = records.filter((r) => r.issue !== undefined).map((r) => caaIdentifier(r.issue));
    const issuewild = records
      .filter((r) => r.issuewild !== undefined)
      .map((r) => caaIdentifier(r.issuewild));
    if (records.length) return { at: cur, issue, issuewild };
    if (cur === zone || !cur.includes(".")) return { at: null, issue: [], issuewild: [] };
    cur = cur.slice(cur.indexOf(".") + 1);
  }
}

/**
 * May a CA with these identifiers issue under `set`? null when the CA is unknown.
 * @returns {boolean | null}
 */
function caaAllows(set, wildcard, issuerDomains) {
  const list = wildcard && set.issuewild.length ? set.issuewild : set.issue;
  if (!set.at || !list.length) return true;
  if (!issuerDomains.length) return null;
  return issuerDomains.some((d) => list.includes(d));
}

/** CAA identifiers for a certificate's issuer, [] when we cannot tell. */
function issuerCaaDomains(cert) {
  if (Array.isArray(cert.caaDomains) && cert.caaDomains.length)
    return cert.caaDomains.map((d) => String(d).toLowerCase());
  const raw = String(cert.issuer || "");
  const o = raw.match(/(?:^|,\s*)O=("([^"]*)"|[^,]+)/);
  const org = (o ? (o[2] ?? o[1]) : raw).trim().toLowerCase();
  const hit = ISSUER_CAA.find(([re]) => re.test(org));
  return hit ? [...hit[1]] : [];
}

/** One key per issuance: crt.sh lists the precertificate and the certificate apart. */
const certKey = (cert) =>
  [
    issuerCaaDomains(cert)[0] || String(cert.issuer || "").toLowerCase(),
    new Date(cert.notBefore).toISOString(),
    [...cert.names].sort().join(","),
  ].join("|");

/**
 * Certificates for the zone or its subdomains, issued after `since`, not alerted yet,
 * from a CA the governing CAA set does not allow.
 * @returns {Promise<{ key: string, names: string[], issuer: string, notBefore: Date, allowed: string[] }[]>}
 */
async function unauthorizedCerts(zone, certs, { since, alerted, resolver = dnsPromises }) {
  const own = (n) => {
    const name = n.replace(/^\*\./, "");
    return name === zone || name.endsWith(`.${zone}`);
  };
  const cache = new Map();
  const seen = new Set();
  const out = [];
  const fresh = certs
    .filter((c) => c.notBefore instanceof Date && c.notBefore > since && c.names.some(own))
    .slice(0, MAX_CERTS);
  for (const cert of fresh) {
    const key = certKey(cert);
    if (alerted.has(key) || seen.has(key)) continue;
    seen.add(key);
    const domains = issuerCaaDomains(cert);
    const names = cert.names.filter(own);
    for (const name of names) {
      const set = await relevantCaa(name, zone, { resolver, cache });
      if (!set) continue;
      const verdict = caaAllows(set, name.startsWith("*."), domains);
      if (verdict === false) {
        const wildcard = name.startsWith("*.") && set.issuewild.length;
        out.push({
          key,
          names,
          issuer: cert.issuer,
          notBefore: cert.notBefore,
          allowed: (wildcard ? set.issuewild : set.issue).filter(Boolean),
        });
        break;
      }
    }
  }
  return out;
}

module.exports = { relevantCaa, caaAllows, issuerCaaDomains, unauthorizedCerts, certKey };
