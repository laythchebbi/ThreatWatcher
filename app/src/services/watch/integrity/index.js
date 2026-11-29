const dnsPromises = require("node:dns/promises");
const logger = require("../../../logger");
const { Domain } = require("../../../models");
const { labelCache } = require("../providers");
const { mapBounded } = require("../dns");
const { fetchCertificates } = require("../certs");
const { fetchDomainRdap } = require("./rdap");
const { checkRegistrable } = require("./registrable");
const { registrableBase } = require("./base");
const { liveNs, lameServers, chainHosts, defaultResolverFor } = require("./dnscheck");
const { relevantCaa, unauthorizedCerts } = require("./caa");
const { integrityEvents, retiredOutcome, integrityFindings } = require("./diff");

const DAY_MS = 24 * 3600_000;
const RDAP_TTL = DAY_MS;
const CHAIN_TTL = 7 * DAY_MS;
const RETIRED_TTL = DAY_MS;
const FIRST_CERT_WINDOW = 7 * DAY_MS;
const CERT_LOOKBACK = 2 * DAY_MS; // CT logs and backdated notBefore lag the check
const MAX_CHAIN_BASES = 30;
const MAX_ALERTED = 200;
const MAX_RETIRED = 20;

const plain = (doc) => (doc && typeof doc.toObject === "function" ? doc.toObject() : doc);
const older = (d, now, ttl) => !d || now.getTime() - new Date(d).getTime() >= ttl;

/** Chain hosts grouped by registrable base; the watched domain itself is skipped. */
function basesOf(zone, hosts) {
  const byBase = new Map();
  for (const h of hosts) {
    const base = registrableBase(h.host);
    if (!base || base === zone || zone.endsWith(`.${base}`)) continue;
    (byBase.get(base) || byBase.set(base, []).get(base)).push(h);
  }
  return [...byBase].slice(0, MAX_CHAIN_BASES);
}

/**
 * One integrity pass over a watched domain (spec 2026-11-29-own-domain-integrity):
 * RDAP daily, live NS and lame check, SPF/MX/NS/CNAME chain (bases weekly), CAA against
 * new certificates, retired domains daily. Retired entries are written here, one by one;
 * the snapshot is returned for the cycle's own update.
 * @param {any} domain the Domain document as the scheduler claimed it
 * @param {{ resolver?: any, resolverFor?: (ip: string) => any, fetchImpl?: any, apiKey?: string, now: Date, cache?: any }} deps
 * @returns {Promise<{ snapshot: object, events: object[] }>}
 */
async function runIntegrity(domain, deps) {
  const { resolver = dnsPromises, fetchImpl, apiKey, now, cache = labelCache } = deps;
  // Only the real resolver gets real per-server queries; a stub resolver without
  // resolverFor skips the lame check instead of reaching the network.
  const resolverFor = deps.resolverFor || (resolver === dnsPromises ? defaultResolverFor : null);
  const doc = plain(domain);
  const zone = doc.name;
  const prev = doc.integrity?.checkedAt ? doc.integrity : null;

  // RDAP, daily
  let rdap = null;
  let rdapSnap = prev?.rdap?.fetchedAt ? prev.rdap : null;
  if (older(rdapSnap?.fetchedAt, now, RDAP_TTL)) {
    const r = await fetchDomainRdap(zone, { fetchImpl });
    if (r.status === "found") {
      rdap = r.facts;
      rdapSnap = { ...r.facts, fetchedAt: now };
    }
  }

  // Delegation, every cycle
  const live = await liveNs(zone, { resolver });
  const ns = live.ok ? live.ns : null;
  const nsHosts = ns || prev?.ns || rdapSnap?.ns || [];
  const lame =
    resolverFor && nsHosts.length
      ? await lameServers(zone, nsHosts, { resolver, resolverFor })
      : null;

  // Chain: everything the domain depends on that someone else could own
  const prevChain = new Map((prev?.chain || []).map((c) => [c.base, c]));
  const bases = basesOf(zone, await chainHosts(zone, { resolver, ns: nsHosts }));
  const chain = await mapBounded(bases, 4, async ([base, hosts]) => {
    const before = prevChain.get(base);
    if (before && !older(before.checkedAt, now, CHAIN_TTL))
      return { base, state: before.state, checkedAt: before.checkedAt, hosts };
    const r = await checkRegistrable(base, { fetchImpl, resolver });
    const state = r.state === "unknown" && before ? before.state : r.state;
    return { base, state, checkedAt: now, hosts };
  });

  // CAA against certificates issued since the last look
  const caa = await relevantCaa(zone, zone, { resolver });
  const certRes = await fetchCertificates(zone, {
    fetchImpl,
    apiKey,
    cursor: prev?.certCursor || null,
    cache,
  });
  const since = prev?.certsCheckedAt
    ? new Date(new Date(prev.certsCheckedAt).getTime() - CERT_LOOKBACK)
    : new Date(now.getTime() - FIRST_CERT_WINDOW);
  const alerted = new Set(prev?.alertedCerts || []);
  const certs = await unauthorizedCerts(zone, certRes.certs || [], { since, alerted, resolver });

  const { events, expiryStage } = integrityEvents({
    prev,
    rdap,
    ns,
    lame,
    chain,
    certs,
    expiryDays: doc.integrityExpiryDays || 30,
    now,
  });
  const lameNow = lame ?? prev?.lame ?? [];
  const caaNow = caa ?? prev?.caa ?? null;
  const snapshot = {
    checkedAt: now,
    rdap: rdapSnap,
    ns: ns || prev?.ns || [],
    lame: lameNow,
    chain,
    caa: caaNow,
    certCursor: certRes.cursor || prev?.certCursor || null,
    certsCheckedAt: certRes.error && !(certRes.certs || []).length ? prev?.certsCheckedAt : now,
    alertedCerts: [...alerted, ...certs.map((c) => c.key)].slice(-MAX_ALERTED),
    expiryStage,
    findings: integrityFindings({ rdap: rdapSnap, lame: lameNow, chain, caa: caaNow }, now),
  };

  // Retired domains, daily, written in place so an entry added meanwhile survives
  const due = (doc.retiredDomains || [])
    .filter((r) => older(r.checkedAt, now, RETIRED_TTL))
    .slice(0, MAX_RETIRED);
  await mapBounded(due, 4, async (entry) => {
    const result = await checkRegistrable(entry.name, { fetchImpl, resolver });
    const { patch, event } = retiredOutcome(entry, result, now);
    const set = Object.fromEntries(
      Object.entries(patch).map(([k, v]) => [`retiredDomains.$.${k}`, v])
    );
    await Domain.updateOne({ _id: doc._id, "retiredDomains.name": entry.name }, { $set: set });
    if (event) events.push(event);
  });

  logger.debug({ domain: zone, events: events.length }, "integrity pass done");
  return { snapshot, events };
}

module.exports = { runIntegrity, MAX_RETIRED };
