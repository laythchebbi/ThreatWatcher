const logger = require("../../../logger");
const { buckets: defaultBuckets } = require("../providers");

/**
 * @typedef {{
 *   registrar: string | null,
 *   registeredAt: Date | null,
 *   expiresAt: Date | null,
 *   statuses: string[],
 *   ns: string[],
 *   dnssec: boolean | null,
 * }} RdapFacts
 */

const eventDate = (body, action) => {
  const ev = (body.events || []).find((e) => e.eventAction === action);
  const d = ev?.eventDate ? new Date(ev.eventDate) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
};

/**
 * The fields the integrity watch compares (RFC 9083 §5.3; status and event names from
 * the IANA RDAP JSON values registry).
 * @returns {RdapFacts}
 */
function parseRdap(body) {
  const registrarEntity = (body.entities || []).find((e) => (e.roles || []).includes("registrar"));
  let registrar = null;
  if (registrarEntity) {
    const fn = (registrarEntity.vcardArray?.[1] || []).find((row) => row[0] === "fn");
    registrar = fn ? String(fn[3]) : registrarEntity.handle ? String(registrarEntity.handle) : null;
  }
  const signed = body.secureDNS?.delegationSigned;
  return {
    registrar,
    registeredAt: eventDate(body, "registration"),
    expiresAt: eventDate(body, "expiration"),
    statuses: (body.status || []).map((s) => String(s).toLowerCase()),
    ns: (body.nameservers || [])
      .map((n) => String(n.ldhName || "").toLowerCase())
      .filter(Boolean)
      .sort(),
    dnssec: typeof signed === "boolean" ? signed : null,
  };
}

/**
 * One RDAP domain lookup through rdap.org. Unlike lookupRdap (which folds both into
 * null), this keeps "the registry has no such domain" apart from "the lookup failed".
 * @returns {Promise<{ status: "found" | "missing" | "error", facts: RdapFacts | null }>}
 */
async function fetchDomainRdap(name, { fetchImpl = fetch, buckets = defaultBuckets } = {}) {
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
    if (res.status === 404) return { status: "missing", facts: null };
    if (!res.ok) return { status: "error", facts: null };
    return { status: "found", facts: parseRdap(/** @type {any} */ (await res.json())) };
  } catch (err) {
    logger.warn({ err: { message: err.message }, name }, "integrity rdap lookup failed");
    return { status: "error", facts: null };
  }
}

module.exports = { fetchDomainRdap, parseRdap };
