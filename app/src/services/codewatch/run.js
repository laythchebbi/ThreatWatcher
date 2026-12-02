const logger = require("../../logger");
const { Domain, Event } = require("../../models");
const CodeWatch = require("../../models/codeWatch");
const CodeSighting = require("../../models/codeSighting");
const { splitDomain } = require("../watch/permute");
const { SEARCHES, probePypi } = require("./sources");
const { matchName, normalise, compact, rank, pypiCandidates } = require("./match");

const DAY_MS = 24 * 3600_000;
const MAX_TERMS = 6;
const MAX_QUERIES = 8;
const PACKAGE_SOURCES = new Set(["npm", "nuget"]);

/**
 * Brand terms from the account's domains: the label and each brand term, compacted for
 * matching, with the spellings worth searching for. Terms under 4 characters are dropped.
 * @returns {{ term: string, queries: string[], domainId: any }[]}
 */
function termsFor(domains) {
  const out = new Map();
  for (const d of domains) {
    const { label } = splitDomain(d.name);
    for (const raw of [label, ...(d.terms || [])]) {
      const term = compact(raw);
      if (term.length < 4 || out.has(term)) continue;
      const spelled = String(raw).trim().toLowerCase();
      out.set(term, { term, queries: [...new Set([spelled, term])], domainId: d._id });
    }
  }
  return [...out.values()].slice(0, MAX_TERMS);
}

/** Queries for one source: brand spellings, plus own package names on package registries. */
function queriesFor(platform, terms, ownPackages) {
  const q = terms.flatMap((t) => t.queries);
  if (PACKAGE_SOURCES.has(platform))
    q.push(...ownPackages.filter((p) => p.ecosystem === platform).map((p) => p.name));
  return [...new Set(q)].slice(0, MAX_QUERIES);
}

/**
 * One run of the code-host and package watch for one account: search every source, match the
 * names, store new code sightings and raise `code_lookalike` events. Each source is fenced; the
 * first failure of a source stops that source and is kept in `lastErrors`.
 * @param {any} watch CodeWatch document
 * @param {{ now?: Date, sources?: Record<string, Function>, probe?: Function, fetchImpl?: any, cache?: any, buckets?: any }} deps
 */
async function runCodeWatch(watch, deps = {}) {
  const { now = new Date(), sources = SEARCHES, probe = probePypi } = deps;
  const net = { fetchImpl: deps.fetchImpl, cache: deps.cache, buckets: deps.buckets };
  const errors = [];
  const update = {
    lastRunAt: now,
    nextRunAt: new Date(now.getTime() + DAY_MS),
    runningSince: null,
    lastErrors: errors,
  };
  const result = { matches: 0, events: 0, skipped: null };
  try {
    const domains = await Domain.find({ userId: watch.userId, kind: { $ne: "supplier" } })
      .sort({ target: 1, createdAt: 1 })
      .lean();
    const terms = termsFor(domains);
    if (!domains.length || !terms.length) {
      errors.push({
        source: "setup",
        message: "Add a domain first; its name is the brand to watch.",
      });
      result.skipped = "no_domains";
      return result;
    }
    const ownPackages = watch.ownPackages || [];
    const ownAccounts = watch.ownAccounts || [];

    const found = [];
    let worked = 0;
    for (const [platform, search] of Object.entries(sources)) {
      try {
        for (const q of queriesFor(platform, terms, ownPackages))
          found.push(...(await search(q, net)));
        worked += 1;
      } catch (err) {
        errors.push({ source: platform, message: String(err.message).slice(0, 200) });
        logger.warn(
          { err: { message: err.message }, source: platform },
          "code watch source failed"
        );
      }
    }
    try {
      found.push(...(await probe(pypiCandidates({ terms, ownPackages }), net)));
      worked += 1;
    } catch (err) {
      errors.push({ source: "pypi", message: String(err.message).slice(0, 200) });
    }

    // Best match per normalised name.
    const matches = new Map();
    for (const c of found) {
      const m = matchName(c, { terms, ownPackages, ownAccounts, now });
      if (!m) continue;
      const key = `${c.platform}:${normalise(c.platform, c.name)}`;
      const prev = matches.get(key);
      if (!prev || rank(m.severity) > rank(prev.m.severity)) matches.set(key, { c, m });
    }
    result.matches = matches.size;

    const baseline = !watch.baselineDoneAt;
    const termDomain = new Map(terms.map((t) => [t.term, t.domainId]));
    const primary = domains[0]._id;
    const existing = await CodeSighting.find({ userId: watch.userId }).lean();
    const byKey = new Map(existing.map((s) => [`${s.platform}:${s.key}`, s]));

    const writes = [];
    const raised = [];
    for (const [k, { c, m }] of matches) {
      const prev = byKey.get(k);
      const key = k.slice(c.platform.length + 1);
      const domainId = (m.term && termDomain.get(m.term)) || prev?.domainId || primary;
      const facts = {
        name: c.name,
        url: c.url,
        assetType: c.assetType,
        owner: c.owner,
        owners: c.owners || [],
        description: c.description,
        sourceCreatedAt: c.sourceCreatedAt ? new Date(c.sourceCreatedAt) : undefined,
        match: { kind: m.type, term: m.term, ownPackage: m.ownPackage, distance: m.distance },
        severity: m.severity,
        lastSeenAt: now,
        domainId,
      };
      for (const f of Object.keys(facts)) if (facts[f] === undefined) delete facts[f];
      let event = null;
      if (!prev) {
        Object.assign(facts, { firstSeenAt: now, baseline, state: "open" });
        event = baseline ? { baseline: true } : {};
      } else if (
        prev.state === "dismissed" &&
        rank(m.severity) > rank(prev.dismissedAtSeverity || "low")
      ) {
        facts.state = "open";
        event = { reopened: true };
      }
      writes.push({
        updateOne: {
          filter: { userId: watch.userId, platform: c.platform, key },
          update: {
            $set: facts,
            $setOnInsert: { userId: watch.userId, platform: c.platform, key },
          },
          upsert: true,
        },
      });
      if (event) raised.push({ k, c, m, domainId, extra: event });
    }
    if (writes.length) await CodeSighting.bulkWrite(writes, { ordered: false });
    if (raised.length) {
      const rows = await CodeSighting.find(
        { userId: watch.userId },
        { platform: 1, key: 1 }
      ).lean();
      const ids = new Map(rows.map((r) => [`${r.platform}:${r.key}`, r._id]));
      await Event.insertMany(
        raised.map(({ k, c, m, domainId, extra }) => ({
          userId: watch.userId,
          domainId,
          kind: "code_lookalike",
          severity: m.severity,
          at: now,
          payload: {
            codeSightingId: ids.get(k),
            platform: c.platform,
            assetType: c.assetType,
            name: c.name,
            url: c.url,
            match: m.type,
            term: m.term,
            ownPackage: m.ownPackage,
            ...extra,
          },
        }))
      );
    }
    result.events = raised.length;
    if (baseline && worked > 0) update.baselineDoneAt = now;
    logger.info(
      { userId: String(watch.userId), ...result, errors: errors.length },
      "code watch done"
    );
  } catch (err) {
    errors.push({ source: "run", message: String(err.message).slice(0, 200) });
    logger.error({ err, userId: String(watch.userId) }, "code watch failed");
  } finally {
    await CodeWatch.updateOne({ _id: watch._id }, { $set: update });
  }
  return result;
}

module.exports = { runCodeWatch, termsFor, queriesFor, MAX_QUERIES };
