const crypto = require("node:crypto");
// Page fetches attach an undici 8 pool; Node 22's built-in fetch rejects it, so default to undici's.
const { fetch: undiciFetch } = require("undici");
const { env } = require("../../config");
const logger = require("../../logger");
const { Sighting, Event, Domain, Mention, DarkwebPage } = require("../../models");
const { runLeaks } = require("./leaks");
require("./hibp"); // registers the HIBP leak source
const { scoreDomains } = require("../similarity");
const { permutations, splitDomain } = require("./permute");
const { resolveCandidates, probeWildcardTlds, tldOf, mapBounded } = require("./dns");
const { fetchCertificates, certCandidates } = require("./certs");
const { detectBrandSubdomains, applyBrandSubdomains } = require("./brand-subdomain");
const { fetchPage, fetchPages, fetchCertificate } = require("./http");
const { lookupRdap } = require("./rdap");
const { checkPosture, postureEvents } = require("./posture");
const { checkDirectSend } = require("./direct-send");
const { labelCache } = require("./providers");
const { checkMailBatch, lookupTenant } = require("./mail");
const { annotateCampaigns } = require("../campaigns");
const { diffDomain } = require("./diff");
const { runIntegrity } = require("./integrity");
const { applyTriage } = require("../triage/apply");

const JITTER_MS = 15 * 60 * 1000;
const DAY_MS = 24 * 3600_000;
const OWN_RDAP_TTL = 30 * DAY_MS;
const POSTURE_TTL = 7 * DAY_MS;
const DIRECT_SEND_TTL = 7 * DAY_MS;
const BASELINE_PAGE_LIMIT = 50;
const RDAP_PER_CYCLE = 50; // the rest land next cycle; the bucket is 60/min
const MAIL_TTL = DAY_MS;
const MAIL_PER_CYCLE = 50; // the tenant lookup bucket is 30/min
const STRIP = new Set(["_id", "userId", "domainId", "createdAt", "updatedAt", "__v"]);

/** now + WATCH_INTERVAL_HOURS ± 15 min, so domains added together drift apart. */
function nextWatchAt(now, random) {
  const unit = random(2).readUInt16BE(0) / 65535; // 0..1
  const offset = (unit * 2 - 1) * JITTER_MS;
  return new Date(now.getTime() + env.WATCH_INTERVAL_HOURS * 3600_000 + offset);
}

/** Run one step; on failure log and return the fallback so the cycle goes on. */
async function step(name, domain, fn, fallback) {
  try {
    return await fn();
  } catch (err) {
    logger.warn(
      { err: { message: err.message }, domain: domain.name, step: name },
      "watch step failed"
    );
    return fallback;
  }
}

/** Leak sources look for the customer's brand; a supplier's domain has none to look for. */
const leaksFor = (domain, args) =>
  domain.kind === "supplier" ? { mentions: 0, events: 0 } : runLeaks(domain, args);

function brandTermsFor(domain) {
  const { label } = splitDomain(domain.name);
  return [...new Set([label, label.replace(/-/g, " "), ...(domain.terms || [])].filter(Boolean))];
}

/**
 * One watch cycle for one protected domain (spec 7.4): permute → certs →
 * wildcard filter → DNS → RDAP → pages → posture → diff → persist →
 * reschedule. Every step is fenced; a broken one never pins the domain.
 * @returns {Promise<{ events: number, sightings: number, source: string }>}
 */
async function runCycle(domain, deps) {
  const {
    worker,
    resolver,
    fetchImpl = undiciFetch,
    apiKey = env.CERTSPOTTER_API_KEY,
    connect,
    lists,
    now = new Date(),
    random = crypto.randomBytes,
    cache = labelCache,
    buckets,
  } = deps;
  const result = { events: 0, sightings: 0, source: "previous" };
  const update = { lastWatchedAt: now, nextWatchAt: nextWatchAt(now, random), watchingSince: null };
  const baseline = !domain.baselineDoneAt;
  const { label } = splitDomain(domain.name);
  const brandTerms = brandTermsFor(domain);
  // A supplier's domain is not the customer's: no posture, no leak sources (spec 2026-11-29).
  const supplier = domain.kind === "supplier";

  try {
    // 1. permutations
    const { candidates: permuted, source } = await permutations(domain.name, {
      worker,
      fetchImpl,
      previous: domain.lastPermutation || [],
    });
    result.source = source;
    if (source !== "previous") update.lastPermutation = permuted;

    // 2. certificates (names before DNS)
    const certResult = await step(
      "certs",
      domain,
      () => fetchCertificates(label, { fetchImpl, apiKey, cursor: domain.certCursor, cache }),
      {
        certs: [],
        cursor: domain.certCursor,
        source: "skipped",
      }
    );
    if (certResult.cursor && certResult.cursor !== domain.certCursor)
      update.certCursor = certResult.cursor;
    const certs = certCandidates(domain.name, certResult.certs);

    // 2b. brand under someone else's domain (acme.sso.guide); SaaS tenants and the
    // owner's other domains leave the candidates (feature #16)
    const owned = await step(
      "own-domains",
      domain,
      () => Domain.find({ userId: domain.userId }, { name: 1 }).lean(),
      []
    );
    const brandSubs = detectBrandSubdomains([...certs.keys()], {
      brandTerms,
      ownDomains: [domain.name, ...owned.map((d) => d.name)],
    });
    for (const host of [...brandSubs.tenants, ...brandSubs.own]) certs.delete(host);

    // 3. DNS (plus names AI assistants gave, which no permutation or certificate produces)
    const previous = await Sighting.find({ domainId: domain._id }).lean();
    const fromAi = previous.filter((s) => s.aiWatch?.firstSeenAt).map((s) => s.lookalike);
    const candidates = [...new Set([...permuted, ...certs.keys(), ...fromAi])];
    const wild = await probeWildcardTlds([...new Set(candidates.map(tldOf))], { resolver, random });
    // An AI-named host is a fact, not a guess: keep it even under a wildcard parent.
    const named = new Set(fromAi);
    // A wildcard under a brand subdomain is the attacker's own domain answering: keep it.
    const kept = candidates.filter(
      (c) => brandSubs.found.has(c) || named.has(c) || !wild.has(tldOf(c))
    );
    const observed = await resolveCandidates(kept, { resolver });
    const prevByName = new Map(previous.map((s) => [s.lookalike, s]));

    // 3b. RDAP: the customer's own domain monthly, lookalikes on their first resolve
    let ownRdap =
      domain.ownRdap?.fetchedAt &&
      now.getTime() - new Date(domain.ownRdap.fetchedAt).getTime() < OWN_RDAP_TTL
        ? domain.ownRdap
        : null;
    if (!ownRdap) {
      const fresh = await step(
        "rdap-own",
        domain,
        () => lookupRdap(domain.name, { fetchImpl }),
        null
      );
      if (fresh) {
        ownRdap = { registrar: fresh.registrar, ns: fresh.ns, fetchedAt: now };
        update.ownRdap = ownRdap;
      }
    }
    const similarity = new Map(
      scoreDomains(domain.name, [...observed.keys()], 0).map((s) => [s.domain, s.similarity])
    );
    const rdap = new Map();
    const needRdap = [...observed.keys()]
      .filter((n) => !prevByName.get(n)?.rdap?.fetchedAt)
      .sort((a, b) => (similarity.get(b) || 0) - (similarity.get(a) || 0))
      .slice(0, RDAP_PER_CYCLE);
    await mapBounded(needRdap, 4, async (name) => {
      const facts = await step("rdap", domain, () => lookupRdap(name, { fetchImpl }), null);
      if (facts) rdap.set(name, facts);
    });

    // 4. pages for resolving names, highest similarity first
    const refKey = `ref:${domain.name}`;
    let referenceText = cache.get(refKey);
    if (referenceText === undefined) {
      const own = await step(
        "own-page",
        domain,
        () => fetchPage(domain.name, { fetchImpl, resolver, brandTerms: [] }),
        null
      );
      referenceText = own?.visibleText || "";
      cache.set(refKey, referenceText);
    }
    const targets = [...observed.keys()].map((lookalike) => ({
      lookalike,
      similarity: similarity.get(lookalike) || 0,
    }));
    const pages = await step(
      "pages",
      domain,
      () =>
        fetchPages(
          targets,
          { fetchImpl, resolver, brandTerms, referenceText, now: () => now },
          { concurrency: 8, limit: baseline ? BASELINE_PAGE_LIMIT : undefined }
        ),
      new Map()
    );
    for (const [name, facts] of pages) {
      if (facts.status) {
        const cert = await step(
          "tls",
          domain,
          () => fetchCertificate(name, connect ? { connect } : {}),
          null
        );
        if (cert) facts.cert = cert;
      }
    }

    // 4b. mail-ready signals: unchecked or older than a day, highest similarity first
    const mailDeps = { resolver, fetchImpl, cache, buckets, now: () => now };
    const mailDue = [...observed.keys()]
      .filter((n) => {
        const at = prevByName.get(n)?.mail?.checkedAt;
        return !at || now.getTime() - new Date(at).getTime() >= MAIL_TTL;
      })
      .sort((a, b) => (similarity.get(b) || 0) - (similarity.get(a) || 0))
      .slice(0, MAIL_PER_CYCLE);
    const mail = mailDue.length
      ? await step(
          "mail",
          domain,
          () => checkMailBatch(mailDue, mailDeps, { mxOf: (n) => observed.get(n)?.mx }),
          new Map()
        )
      : new Map();
    let ownTenantId = null;
    // The customer's own tenant only matters when a lookalike has one.
    if ([...mail.values()].some((f) => f.m365?.tenantId)) {
      await step("campaigns", domain, () => annotateCampaigns(domain, mail), null);
      const own = await step("m365-own", domain, () => lookupTenant(domain.name, mailDeps), null);
      ownTenantId = own?.tenantId || null;
    }

    // 5a. own-domain posture, weekly
    const postureDue =
      !domain.posture?.checkedAt ||
      now.getTime() - new Date(domain.posture.checkedAt).getTime() > POSTURE_TTL;
    let extraEvents = [];
    if (postureDue && !supplier) {
      const posture = await step(
        "posture",
        domain,
        () =>
          checkPosture(domain.name, {
            resolver,
            dkimSelector: domain.dkimSelector,
            now: () => now,
          }),
        null
      );
      if (posture) {
        extraEvents = postureEvents(domain.posture?.grade ? domain.posture : null, posture).map(
          (e) => (baseline ? { ...e, payload: { ...e.payload, baseline: true } } : e)
        );
        update.posture = posture;
      }
    }

    // 5a'. Direct Send exposure, weekly (own TTL so existing domains get it next cycle)
    if (
      !supplier &&
      (!domain.directSend?.checkedAt ||
        now.getTime() - new Date(domain.directSend.checkedAt).getTime() > DIRECT_SEND_TTL)
    ) {
      const directSend = await step(
        "direct-send",
        domain,
        () => checkDirectSend(domain.name, { resolver, fetchImpl, now: () => now }),
        null
      );
      if (directSend) update.directSend = directSend;
    }

    // 5c. own-domain integrity: registration, delegation, CAA, chain, retired domains
    const integrity = supplier
      ? null
      : await step(
          "integrity",
          domain,
          () =>
            runIntegrity(domain, {
              resolver,
              resolverFor: deps.resolverFor,
              fetchImpl,
              apiKey,
              now,
              cache,
            }),
          null
        );
    if (integrity) {
      update.integrity = integrity.snapshot;
      extraEvents = extraEvents.concat(integrity.events);
    }

    // 6. diff + triage rules + persist
    const diffed = diffDomain({
      domain,
      previous,
      observed,
      candidates: kept,
      lists,
      now,
      baseline,
      certs,
      pages,
      rdap,
      ownRdap,
      mail,
      ownTenantId,
    });
    applyBrandSubdomains({
      upserts: diffed.upserts,
      events: diffed.events,
      previous,
      found: brandSubs.found,
      baseline,
    });
    const { upserts, events } = await step(
      "triage",
      domain,
      () => applyTriage(domain, diffed, { now }),
      diffed
    );
    if (upserts.length) {
      await Sighting.bulkWrite(
        upserts.map((u) => {
          const fields = Object.fromEntries(Object.entries(u).filter(([k]) => !STRIP.has(k)));
          return {
            updateOne: {
              filter: { domainId: domain._id, lookalike: u.lookalike },
              update: {
                $set: fields,
                $setOnInsert: { userId: domain.userId, domainId: domain._id },
              },
              upsert: true,
            },
          };
        }),
        { ordered: false }
      );
    }
    const all = [...events, ...extraEvents];
    if (all.length) {
      const rows = await Sighting.find(
        { domainId: domain._id, lookalike: { $in: events.map((e) => e.lookalike) } },
        { lookalike: 1 }
      ).lean();
      const idByName = new Map(rows.map((r) => [r.lookalike, r._id]));
      await Event.insertMany(
        all.map((e) => ({
          userId: domain.userId,
          domainId: domain._id,
          sightingId: e.lookalike ? idByName.get(e.lookalike) : undefined,
          kind: e.kind,
          severity: e.severity,
          at: now,
          payload: e.payload,
          ...(supplier ? { audience: "finance" } : {}),
        }))
      );
    }
    // 5b. leak mentions (crawled pages, HIBP), newer than the last watch
    const leaks = await step(
      "leaks",
      domain,
      () =>
        leaksFor(domain, {
          models: { Mention, DarkwebPage, Event, Domain },
          now,
          since: domain.lastWatchedAt || null,
          baseline,
          fetchImpl,
          cache,
        }),
      { mentions: 0, events: 0 }
    );
    result.events = all.length + leaks.events;
    result.sightings = upserts.length;
    const hadPermutations = source !== "previous" || (domain.lastPermutation || []).length > 0;
    if (baseline && hadPermutations) update.baselineDoneAt = now;
    logger.info(
      { domain: domain.name, ...result, baseline, certs: certs.size, pages: pages.size },
      "watch cycle done"
    );
  } catch (err) {
    logger.error({ err, domain: domain.name }, "watch cycle failed");
  } finally {
    await Domain.updateOne({ _id: domain._id }, { $set: update });
  }
  return result;
}

module.exports = { runCycle, nextWatchAt, brandTermsFor };
