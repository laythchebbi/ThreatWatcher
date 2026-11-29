const fs = require("node:fs");
const path = require("node:path");
const dnsPromises = require("node:dns/promises");
const { buckets: defaultBuckets } = require("../watch/providers");

const COMMON_FILE = path.resolve(__dirname, "../../../data/aiwatch-common-hosts.json");

// Second-level suffixes under which names are registered one level deeper. Not the public
// suffix list: a miss makes the check ask about a shorter, registered name (the safe side).
const TWO_PART = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.za",
  "co.jp",
  "co.in",
  "co.il",
  "co.kr",
  "com.br",
  "com.mx",
  "com.ar",
  "com.tr",
  "com.cn",
  "com.hk",
  "com.sg",
  "com.tn",
  "com.my",
  "com.ph",
  "com.pk",
  "com.ng",
  "com.eg",
  "com.sa",
  "qc.ca",
]);

/** "a.b.acme.co.uk" → "acme.co.uk" */
function registrableName(host) {
  const labels = String(host).toLowerCase().split(".");
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  return TWO_PART.has(lastTwo) ? labels.slice(-3).join(".") : lastTwo;
}

/** The host is one of `ownNames` or under one of them. */
function isOwned(host, ownNames) {
  const h = String(host).toLowerCase();
  return ownNames.some((n) => {
    const own = String(n).toLowerCase();
    return h === own || h.endsWith(`.${own}`);
  });
}

/** @returns {Set<string>} */
function loadCommonHosts(file = COMMON_FILE) {
  return new Set(
    JSON.parse(fs.readFileSync(file, "utf8")).items.map((s) => String(s).toLowerCase())
  );
}

function isCommon(host, common) {
  return common.has(registrableName(host));
}

/**
 * Is the host's registrable name registered? Name servers in DNS settle it; on NXDOMAIN, RDAP
 * (rdap.org) decides: 404 is unregistered, 200 registered. Anything else is "unknown", so a
 * flaky lookup never sends a live name to the registration advisor.
 * @returns {Promise<"registered" | "unregistered" | "unknown">}
 */
async function checkRegistration(
  host,
  { resolver = dnsPromises, fetchImpl = fetch, buckets = defaultBuckets } = {}
) {
  const name = registrableName(host);
  try {
    const ns = await resolver.resolveNs(name);
    if (ns.length) return "registered";
  } catch (err) {
    const code = /** @type {any} */ (err).code;
    if (code !== "ENOTFOUND" && code !== "ENODATA") return "unknown";
  }
  await buckets.rdap.take();
  try {
    const res = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(name)}`, {
      redirect: "follow",
      headers: {
        Accept: "application/rdap+json, application/json",
        "User-Agent": "ThreatWatcher/2",
      },
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status === 404) return "unregistered";
    if (res.ok) return "registered";
    return "unknown";
  } catch {
    return "unknown";
  }
}

module.exports = { registrableName, isOwned, isCommon, loadCommonHosts, checkRegistration };
