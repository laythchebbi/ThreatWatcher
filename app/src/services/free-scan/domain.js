const net = require("node:net");
const { domainToASCII } = require("node:url");
const dnsPromises = require("node:dns/promises");
const { isPrivateIp } = require("../watch/http");

// Names that never point at the public internet (RFC 6761, 6762, 7686, 8375, 9476 and the
// usual private suffixes). A public scan must never send a lookup or fetch under these.
const RESERVED_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "intranet",
  "lan",
  "home",
  "corp",
  "private",
  "test",
  "example",
  "invalid",
  "onion",
  "arpa",
  "localdomain",
  "alt",
]);

// Second levels that registries sell under (acme.co.uk, acme.com.au). Anything else with
// three labels is a subdomain, which this page does not scan.
const SECOND_LEVELS = new Set([
  "ac",
  "co",
  "com",
  "edu",
  "go",
  "gob",
  "gouv",
  "gov",
  "ltd",
  "me",
  "ne",
  "net",
  "nhs",
  "nom",
  "or",
  "org",
  "plc",
  "sch",
]);

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** True when the name sits under a TLD that never reaches the public internet. */
function isReservedTld(name) {
  const labels = String(name).toLowerCase().split(".");
  return RESERVED_TLDS.has(labels[labels.length - 1]);
}

/**
 * Turn what a visitor typed into a registrable name, or say why not.
 * @param {unknown} input
 * @returns {{ name: string } | { error: string }}
 */
function normalise(input) {
  let s = String(input ?? "")
    .trim()
    .toLowerCase();
  if (!s) return { error: "empty" };
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  s = s.split(/[/?#]/)[0];
  if (s.includes("@")) return { error: "bad_label" };
  if (s.startsWith("[") || net.isIP(s)) return { error: "ip_literal" };
  s = s.replace(/:\d+$/, "").replace(/\.+$/, "");
  if (!s) return { error: "empty" };
  if (net.isIP(s)) return { error: "ip_literal" };
  if (!s.includes(".")) return { error: "single_label" };
  // WHATWG host parsing reads a numeric last label as IPv4 and fails, so check it first.
  if (/\.\d+$/.test(s)) return { error: "bad_tld" };
  const ascii = domainToASCII(s);
  if (!ascii) return { error: "bad_label" };
  if (ascii.length > 253) return { error: "too_long" };
  let labels = ascii.split(".");
  if (!labels.every((l) => LABEL.test(l))) return { error: "bad_label" };
  if (labels.length > 2 && labels[0] === "www") labels = labels.slice(1);

  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) return { error: "bad_tld" };
  if (RESERVED_TLDS.has(tld)) return { error: "reserved" };
  if (labels[labels.length - 2] === "example") return { error: "reserved" };
  if (!TLD.test(tld)) return { error: "bad_tld" };
  if (labels.length > 3) return { error: "too_deep" };
  if (labels.length === 3 && !SECOND_LEVELS.has(labels[1])) return { error: "too_deep" };
  return { name: labels.join(".") };
}

// Carrier-grade NAT (100.64.0.0/10) is not internet-routable either; isPrivateIp leaves it out.
const isCgnat = (ip) => {
  const m = /^100\.(\d+)\./.exec(ip);
  return Boolean(m && Number(m[1]) >= 64 && Number(m[1]) <= 127);
};

/**
 * The scanned name itself must exist in public DNS and must not point inside a network.
 * @param {string} name
 * @param {{ resolver?: any }} [opts]
 * @returns {Promise<{ ok: true } | { error: "private_target" | "not_found" }>}
 */
async function assertPublic(name, { resolver = dnsPromises } = {}) {
  const addrs = [];
  for (const fn of ["resolve4", "resolve6"]) {
    try {
      addrs.push(...(await resolver[fn](name)));
    } catch {
      /* a missing family is normal */
    }
  }
  if (addrs.some((a) => isPrivateIp(a) || isCgnat(a))) return { error: "private_target" };
  if (addrs.length) return { ok: true };
  for (const fn of ["resolveMx", "resolveNs"]) {
    try {
      if ((await resolver[fn](name)).length) return { ok: true };
    } catch {
      /* try the next */
    }
  }
  return { error: "not_found" };
}

module.exports = { normalise, assertPublic, isReservedTld, isCgnat, RESERVED_TLDS };
