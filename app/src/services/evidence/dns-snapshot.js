const dnsPromises = require("node:dns/promises");

const TYPES = [
  ["A", "resolve4"],
  ["AAAA", "resolve6"],
  ["CNAME", "resolveCname"],
  ["MX", "resolveMx"],
  ["NS", "resolveNs"],
  ["TXT", "resolveTxt"],
  ["CAA", "resolveCaa"],
  ["SOA", "resolveSoa"],
];

/** Sorted copy so two snapshots of the same zone compare equal. */
function normalise(type, value) {
  if (type === "TXT") return value.map((parts) => parts.join("")).sort();
  if (type === "MX")
    return [...value].sort((a, b) => a.priority - b.priority || (a.exchange < b.exchange ? -1 : 1));
  if (Array.isArray(value) && value.every((v) => typeof v === "string")) return [...value].sort();
  return value;
}

/**
 * Every common record type for `name` at one moment, through the host's resolver.
 * An empty type is kept as its error code (ENODATA, ENOTFOUND) because "no record" is evidence too.
 * @param {string} name
 * @param {{ resolver?: any, now?: () => Date }} [opts]
 */
async function snapshotDns(name, { resolver = dnsPromises, now = () => new Date() } = {}) {
  const records = {};
  const errors = {};
  const queriedAt = now().toISOString();
  await Promise.all(
    TYPES.map(async ([type, fn]) => {
      if (typeof resolver[fn] !== "function") {
        errors[type] = "unsupported";
        return;
      }
      try {
        records[type] = normalise(type, await resolver[fn](name));
      } catch (err) {
        errors[type] = err.code || "error";
      }
    })
  );
  return {
    name,
    queriedAt,
    // The capture host's resolver addresses are internal; the package goes to third parties.
    resolver: "the capture server's configured recursive resolver (addresses withheld)",
    records,
    errors,
  };
}

module.exports = { snapshotDns };
