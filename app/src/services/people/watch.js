// One executive-name-watch run for one person (spec 2026-11-29-exec-name-watch).
// Every log line carries the person's id, never a name; error text goes through redactNames().
const { env } = require("../../config");
const defaultLogger = require("../../logger");
const { Domain, Sighting, DarkwebPage } = require("../../models");
const WatchedPerson = require("../../models/watchedPerson");
const PersonMatch = require("../../models/personMatch");
const { resolveCandidates, probeWildcardTlds, tldOf } = require("../watch/dns");
const { fetchCertificates, MIN_LABEL } = require("../watch/certs");
const names = require("./names");
const { itemRef, redactOnion } = require("../darkweb/refs");
const { expiresAt } = require("./index");

const MAX_NEW_PER_RUN = 25;
const EXCERPT_RADIUS = 80;
const EXCERPT_MAX = 200;
const MAX_PAGES = 500;
const MAX_SIGHTINGS = 5000;
const KEYWORDS =
  /\b(password|passwords|passwd|credentials?|combo|combolist|dump|login|mot de passe|identifiants?)\b/i;

const LOOSE = {
  a: "aàáâãäåAÀÁÂÃÄÅ",
  c: "cçCÇ",
  e: "eèéêëEÈÉÊË",
  i: "iìíîïIÌÍÎÏ",
  n: "nñNÑ",
  o: "oòóôõöøOÒÓÔÕÖØ",
  u: "uùúûüUÙÚÛÜ",
  y: "yýÿYÝŸ",
};

/** Accent-tolerant, case-insensitive regex for a folded word (Mongo prefilter). */
function looseRegex(word) {
  return [...word]
    .map((ch) => (LOOSE[ch] ? `[${LOOSE[ch]}]` : ch.replace(/[^a-z0-9]/g, "")))
    .join("");
}

/** Longest word of the last name and of each other name: one of them is on any page that matches. */
function prefilterFor(m) {
  const longest = (w) => [...w].sort((a, b) => b.length - a.length)[0];
  const picks = [longest(m.last), ...m.aliases.map(longest)].filter((w) => w && w.length >= 2);
  return new RegExp([...new Set(picks)].map(looseRegex).join("|"), "i");
}

function severityFor(source, match, text) {
  if (source === "leak" && match.brand && KEYWORDS.test(text || "")) return "critical";
  return match.brand ? "high" : "medium";
}

function excerptAround(text, start, end) {
  const from = Math.max(0, start - EXCERPT_RADIUS);
  return text
    .slice(from, end + EXCERPT_RADIUS)
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, EXCERPT_MAX);
}

/**
 * Search the consented sources for one person and store new matches.
 * @param {any} person a WatchedPerson (lean)
 * @param {{ resolver?: any, fetchImpl?: any, apiKey?: string, cache?: any, buckets?: any, now?: Date, log?: any, random?: any }} [deps]
 * @returns {Promise<{ found: number, stored: number, capped: boolean, errors: string[] }>}
 */
async function runPersonWatch(person, deps = {}) {
  const {
    resolver,
    fetchImpl,
    apiKey = env.CERTSPOTTER_API_KEY,
    cache,
    buckets,
    now = new Date(),
    log = defaultLogger,
    random,
  } = deps;
  const personId = String(person._id);
  const m = names.buildMatcher(person);
  const scope = new Set(person.consent?.scope || []);
  const since = person.lastRunAt ? new Date(person.lastRunAt) : null;
  const baseline = !person.baselineDoneAt;
  const errors = [];
  const update = {
    lastRunAt: now,
    nextRunAt: new Date(now.getTime() + env.WATCH_INTERVAL_HOURS * 3600_000),
    runningSince: null,
  };

  /** Fence one source: on failure keep going, record a name-free reason. */
  async function source(name, fn) {
    if (!scope.has(name)) return [];
    try {
      return await fn();
    } catch (err) {
      const reason = names.redactNames(String(err?.message || err), m).slice(0, 200);
      errors.push(`${name}: ${reason}`);
      log.warn({ personId, step: name, err: { message: reason } }, "person watch step failed");
      return [];
    }
  }

  const result = { found: 0, stored: 0, capped: false, errors };
  try {
    const domains = await Domain.find(
      { userId: person.userId, kind: { $ne: "supplier" } },
      { name: 1, terms: 1 }
    ).lean();
    const brand = names.brandKeys(
      domains.map((d) => d.name),
      domains.flatMap((d) => d.terms || [])
    );
    /** @type {Map<string, any>} */
    const found = new Map();
    const keep = (src, ref, match, extra = {}) => {
      if (!names.accepted(match, m)) return;
      const key = `${src}|${ref}`;
      if (found.has(key)) return;
      found.set(key, {
        source: src,
        ref,
        variant: match.variant,
        brand: match.brand,
        severity: severityFor(src, match, extra.text),
        excerpt: extra.excerpt || "",
      });
    };

    await source("registration", async () => {
      const candidates = names.registrationCandidates(m, brand);
      const wild = await probeWildcardTlds([...new Set(candidates.map(tldOf))], {
        resolver,
        ...(random ? { random } : {}),
      });
      const kept = candidates.filter((c) => !wild.has(tldOf(c)));
      const observed = await resolveCandidates(kept, { resolver, concurrency: 10 });
      for (const host of observed.keys())
        keep("registration", host, names.matchDomain(host, m, brand));
    });

    await source("lookalike", async () => {
      const query = { userId: person.userId };
      if (since) query.firstSeenAt = { $gt: since };
      const rows = await Sighting.find(query, { lookalike: 1 }).limit(MAX_SIGHTINGS).lean();
      for (const s of rows)
        keep("lookalike", s.lookalike, names.matchDomain(s.lookalike, m, brand));
    });

    await source("certificate", async () => {
      const label = m.first.join("") + m.last.join("");
      if (label.length < MIN_LABEL) return;
      const out = await fetchCertificates(label, {
        fetchImpl,
        apiKey,
        cursor: person.certCursor || null,
        ...(cache ? { cache } : {}),
        ...(buckets ? { buckets } : {}),
      });
      if (out.error) throw new Error(out.error);
      if (out.cursor && out.cursor !== person.certCursor) update.certCursor = out.cursor;
      for (const cert of out.certs)
        for (const raw of cert.names) {
          const host = raw.replace(/^\*\./, "");
          keep("certificate", host, names.matchDomain(host, m, brand));
        }
    });

    await source("leak", async () => {
      const re = prefilterFor(m);
      const query = { $or: [{ title: re }, { body: re }] };
      if (since) query.crawledAt = { $gt: since };
      const pages = await DarkwebPage.find(query).sort({ crawledAt: -1 }).limit(MAX_PAGES).lean();
      for (const page of pages) {
        // Redact before matching and slicing, so no window edge can leave part of an address.
        // A Telegram title is the start of the post, so only the body is searched.
        const title = page.sourceKind === "telegram" ? "" : page.title || "";
        const text = redactOnion(`${title}\n${page.body || ""}`);
        const match = names.matchText(text, m, brand);
        if (!match) continue;
        keep("leak", itemRef(page), match, {
          text,
          excerpt: excerptAround(text, match.start, match.end),
        });
      }
    });

    result.found = found.size;
    const existing = await PersonMatch.find({ personId: person._id }, { source: 1, ref: 1 }).lean();
    const known = new Set(existing.map((e) => `${e.source}|${e.ref}`));
    const seen = [...found.entries()].filter(([k]) => known.has(k)).map(([, v]) => v);
    const fresh = [...found.entries()].filter(([k]) => !known.has(k)).map(([, v]) => v);
    result.capped = fresh.length > MAX_NEW_PER_RUN;
    const stored = fresh.slice(0, MAX_NEW_PER_RUN);
    const ops = [
      ...seen.map((v) => ({
        updateOne: {
          filter: { personId: person._id, source: v.source, ref: v.ref },
          update: { $set: { lastSeenAt: now, expiresAt: expiresAt(now) } },
        },
      })),
      ...stored.map((v) => ({
        updateOne: {
          filter: { personId: person._id, source: v.source, ref: v.ref },
          update: {
            $setOnInsert: {
              ...v,
              userId: person.userId,
              personId: person._id,
              baseline,
              firstSeenAt: now,
              alertedAt: null,
            },
            $set: { lastSeenAt: now, expiresAt: expiresAt(now) },
          },
          upsert: true,
        },
      })),
    ];
    if (ops.length) await PersonMatch.bulkWrite(ops, { ordered: false });
    result.stored = stored.length;
    if (baseline) update.baselineDoneAt = now;
  } catch (err) {
    const reason = names.redactNames(String(err?.message || err), m).slice(0, 200);
    errors.push(reason);
    log.error({ personId, err: { message: reason } }, "person watch failed");
  } finally {
    update.lastRun = {
      at: now,
      found: result.found,
      stored: result.stored,
      capped: result.capped,
      errors,
    };
    await WatchedPerson.updateOne({ _id: person._id }, { $set: update });
  }
  log.info(
    { personId, found: result.found, stored: result.stored, capped: result.capped, baseline },
    "person watch done"
  );
  return result;
}

module.exports = { runPersonWatch, MAX_NEW_PER_RUN, looseRegex };
