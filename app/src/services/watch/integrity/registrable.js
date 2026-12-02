const dnsPromises = require("node:dns/promises");
const { fetchDomainRdap } = require("./rdap");

/**
 * Can anyone register `name` right now? "free" needs two independent answers: the
 * registry has no record (RDAP 404) and the name has no delegation (NS → ENOTFOUND).
 * rdap.org also answers 404 for TLDs without an RDAP server, and a registered name can
 * lack a delegation, so either answer alone gives "unknown".
 * @param {string} name
 * @param {{ fetchImpl?: any, resolver?: any, buckets?: any }} [opts]
 * @returns {Promise<{ state: "free" | "registered" | "unknown", registrar?: string | null, registeredAt?: Date | null }>}
 */
async function checkRegistrable(name, { fetchImpl, resolver = dnsPromises, buckets } = {}) {
  const rdap = await fetchDomainRdap(name, { fetchImpl, buckets });
  if (rdap.status === "found")
    return {
      state: "registered",
      registrar: rdap.facts.registrar,
      registeredAt: rdap.facts.registeredAt,
    };
  if (rdap.status === "error") return { state: "unknown" };
  try {
    await resolver.resolveNs(name);
    return { state: "unknown" };
  } catch (err) {
    return { state: err?.code === "ENOTFOUND" ? "free" : "unknown" };
  }
}

module.exports = { checkRegistrable };
