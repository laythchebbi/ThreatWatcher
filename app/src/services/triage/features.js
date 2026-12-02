/**
 * The structured facts the rating model learns from. Every value is in [0, 1], so a weight
 * reads as "what this signal is worth when present" and nothing needs standardising.
 */
const FEATURES = [
  { key: "similarity", label: "Name is close to yours" },
  { key: "punycode", label: "Uses look-alike characters (IDN)" },
  { key: "substring", label: "Contains your brand" },
  { key: "resolves", label: "Resolves in DNS" },
  { key: "mx", label: "Can receive mail (MX)" },
  { key: "parked", label: "Parked" },
  { key: "cdn", label: "Behind a CDN" },
  { key: "cert", label: "Has a TLS certificate" },
  { key: "pageLive", label: "Web page is live" },
  { key: "passwordForm", label: "Page has a password form" },
  { key: "brandOnPage", label: "Page shows your brand" },
  { key: "pageSimilarity", label: "Page looks like yours" },
  { key: "newRegistration", label: "Registered within 30 days of first sight" },
  { key: "sameRegistrar", label: "Same registrar as your domain" },
  { key: "sharedNs", label: "Shares a name server with your domain" },
  { key: "classifier", label: "URL classifier score" },
];

const NEW_REGISTRATION_MS = 30 * 24 * 3600_000;

const clamp01 = (v) =>
  typeof v === "number" && Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0;
const bit = (v) => (v ? 1 : 0);

/** "GoDaddy.com, LLC" and "godaddy com llc" compare equal. */
function normRegistrar(s) {
  return String(s || "")
    .toLowerCase()
    .replace(/[.,]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/** Lower-case host without the trailing root dot. */
const normHost = (h) =>
  String(h || "")
    .toLowerCase()
    .trim()
    .replace(/\.$/, "");

/** Every name server we know for a sighting: DNS answers and RDAP. */
function nameServersOf(s) {
  return [...new Set([...(s?.dns?.ns || []), ...(s?.rdap?.ns || [])].map(normHost))].filter(
    Boolean
  );
}

/**
 * @param {any} s a sighting (lean or document)
 * @param {any} domain the protected domain, for its own registrar and name servers
 * @returns {Record<string, number>}
 */
function featuresOf(s, domain) {
  const own = domain?.ownRdap || {};
  const status = s?.http?.status;
  const registeredAt = s?.rdap?.registeredAt ? new Date(s.rdap.registeredAt).getTime() : null;
  const seenAt = s?.firstSeenAt ? new Date(s.firstSeenAt).getTime() : Date.now();
  const ownNs = new Set((own.ns || []).map(normHost));
  return {
    similarity: clamp01(s?.similarity),
    punycode: bit(s?.punycode),
    substring: bit(s?.substring),
    resolves: bit(s?.dns?.resolves),
    mx: bit(s?.dns?.mx?.length),
    parked: bit(s?.infra?.parked),
    cdn: bit(s?.infra?.cdn),
    cert: bit(s?.cert?.firstIssuedAt || s?.cert?.notBefore || s?.cert?.issuer),
    pageLive: bit(typeof status === "number" && status >= 200 && status < 400),
    passwordForm: bit(s?.http?.hasPasswordForm),
    brandOnPage: bit(s?.http?.brandTermFound),
    pageSimilarity: clamp01(s?.http?.similarity),
    newRegistration: bit(registeredAt !== null && registeredAt >= seenAt - NEW_REGISTRATION_MS),
    sameRegistrar: bit(
      s?.rdap?.registrar &&
        own.registrar &&
        normRegistrar(s.rdap.registrar) === normRegistrar(own.registrar)
    ),
    sharedNs: bit(nameServersOf(s).some((n) => ownNs.has(n))),
    classifier: clamp01(s?.ml?.score),
  };
}

module.exports = { FEATURES, featuresOf, normRegistrar, normHost, nameServersOf, clamp01 };
