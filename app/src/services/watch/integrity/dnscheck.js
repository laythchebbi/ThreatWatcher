const dnsPromises = require("node:dns/promises");
const { mapBounded } = require("../dns");
const { isPrivateIp } = require("../http");

const SPF_LOOKUPS = 10; // RFC 7208 §4.6.4
const CNAME_HOPS = 3;
const CNAME_NAMES = ["www", "mail", "autodiscover"];
const clean = (h) =>
  String(h || "")
    .toLowerCase()
    .replace(/\.$/, "");

/**
 * The zone's NS set as DNS answers it now. `ok: false` on any failure, so a resolver
 * hiccup is never read as "the name servers changed to nothing".
 * @returns {Promise<{ ok: boolean, ns: string[] }>}
 */
async function liveNs(zone, { resolver = dnsPromises } = {}) {
  try {
    const ns = [...new Set((await resolver.resolveNs(zone)).map(clean))].filter(Boolean).sort();
    return ns.length ? { ok: true, ns } : { ok: false, ns: [] };
  } catch {
    return { ok: false, ns: [] };
  }
}

/** One resolver pinned to `ip`, one try, three seconds. */
function defaultResolverFor(ip) {
  const r = new dnsPromises.Resolver({ timeout: 3000, tries: 1 });
  r.setServers([ip]);
  return r;
}

/**
 * Name servers that do not answer SOA for `zone`. Node does not expose the AA flag, so a
 * server that answers recursively passes; dead, refusing and unresolvable servers do not.
 * Servers whose address is private are skipped, never queried.
 * @returns {Promise<{ host: string, reason: string }[]>}
 */
async function lameServers(
  zone,
  nsHosts,
  { resolver = dnsPromises, resolverFor = defaultResolverFor } = {}
) {
  const out = await mapBounded(nsHosts, 4, async (host) => {
    let addrs;
    try {
      addrs = await resolver.resolve4(host);
    } catch {
      return { host, reason: "no_address" };
    }
    const ip = addrs.find((a) => !isPrivateIp(a));
    if (!ip) return null;
    try {
      const soa = await resolverFor(ip).resolveSoa(zone);
      return soa ? null : { host, reason: "no_answer" };
    } catch (err) {
      return { host, reason: String(err?.code || "no_answer") };
    }
  });
  return out.filter(Boolean);
}

async function txt(resolver, name) {
  try {
    return (await resolver.resolveTxt(name)).map((parts) => parts.join(""));
  } catch {
    return [];
  }
}

/** Hosts an SPF record names: include/redirect (followed), a/mx/exists (kept). */
async function spfHosts(zone, resolver) {
  const hosts = [];
  const seen = new Set([zone]);
  const queue = [zone];
  let lookups = 0;
  while (queue.length) {
    const name = queue.shift();
    if (name !== zone) {
      if (lookups >= SPF_LOOKUPS) break;
      lookups += 1;
    }
    const spf = (await txt(resolver, name)).find((r) => /^v=spf1\b/i.test(r));
    if (!spf) continue;
    for (const raw of spf.split(/\s+/).slice(1)) {
      const term = raw.replace(/^[-+~?]/, "");
      const m = term.match(/^(include:|redirect=|a:|mx:|exists:)(.+)$/i);
      if (!m) continue;
      const host = clean(m[2].split("/")[0]);
      if (!host || host.includes("%") || seen.has(host)) continue;
      seen.add(host);
      hosts.push({ host, via: "spf" });
      if (/^(include:|redirect=)$/i.test(m[1])) queue.push(host);
    }
  }
  return hosts;
}

/**
 * Every outside host the domain depends on: SPF, MX, the given NS hosts, and the CNAME
 * chains of www, mail and autodiscover (three hops each).
 * @param {string} zone
 * @param {{ resolver?: object, ns: string[] }} opts
 * @returns {Promise<{ host: string, via: string }[]>} via is spf, mx, ns or cname
 */
async function chainHosts(zone, { resolver = dnsPromises, ns }) {
  const out = await spfHosts(zone, resolver);
  try {
    for (const r of await resolver.resolveMx(zone))
      out.push({ host: clean(r.exchange), via: "mx" });
  } catch {
    /* no MX */
  }
  for (const host of ns) out.push({ host: clean(host), via: "ns" });
  for (const sub of CNAME_NAMES) {
    let name = `${sub}.${zone}`;
    for (let hop = 0; hop < CNAME_HOPS; hop++) {
      let target;
      try {
        target = clean((await resolver.resolveCname(name))[0]);
      } catch {
        break;
      }
      if (!target) break;
      out.push({ host: target, via: "cname" });
      name = target;
    }
  }
  const seen = new Set();
  return out.filter((h) => {
    const key = `${h.via} ${h.host}`;
    if (!h.host || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

module.exports = { liveNs, lameServers, chainHosts, defaultResolverFor, CNAME_NAMES };
