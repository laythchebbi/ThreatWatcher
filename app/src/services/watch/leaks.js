const { compare, bump, hashExcerpt } = require("./severity");
const { writeMentions, leakEventPayload } = require("./mention-writer");
const { splitDomain } = require("./permute");
const { itemRef, itemLink, redactOnion, mentionSourceFor } = require("../darkweb/refs");

const EXCERPT_RADIUS = 200;
const KEYWORDS = /\b(password|passwords|credential|credentials|combo|combolist|dump)\b/i;

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Whole-word, case-insensitive, "-" and whitespace treated alike. */
function termRegex(term) {
  const pattern = escapeRegex(String(term).toLowerCase()).replace(/[-\s]+/g, "[-\\s]+");
  return new RegExp(`\\b${pattern}\\b`, "i");
}

/** Excerpt around the first matching term, or null. */
function matchPage(page, terms, domainName) {
  const haystack = `${page.title || ""} ${page.body || ""}`;
  const matchedTerms = [];
  let first = -1;
  for (const term of [...terms, domainName]) {
    const m = termRegex(term).exec(haystack);
    if (!m) continue;
    if (term !== domainName) matchedTerms.push(term);
    if (first < 0 || m.index < first) first = m.index;
  }
  if (first < 0) return null;
  const start = Math.max(0, first - EXCERPT_RADIUS);
  const excerpt = haystack
    .slice(start, first + EXCERPT_RADIUS)
    .replace(/\s+/g, " ")
    .trim();
  return { excerpt, matchedTerms };
}

/**
 * Hash of a web or onion page excerpt that ignores what such pages change on every
 * read (view counters, "3 hours ago"): lower-cased, each digit run as "0", spaces
 * collapsed. Only the hash is normalised; the stored excerpt stays as read.
 * @param {string} excerpt
 */
function pageExcerptHash(excerpt) {
  return hashExcerpt(
    String(excerpt).toLowerCase().replace(/\d+/g, "0").replace(/\s+/g, " ").trim()
  );
}

/** The domain itself, optionally as an @domain address, not inside a longer name. */
function domainRegex(domainName) {
  return new RegExp(`(^|[^a-z0-9-])@?${escapeRegex(domainName.toLowerCase())}(?![a-z0-9-])`, "i");
}

/** Search terms for a domain: its label plus the customer's own terms. */
function watchTerms(domain) {
  return [...new Set([splitDomain(domain.name).label, ...(domain.terms || [])])];
}

/**
 * Spec 7.3: customer term = high, auto label = medium; critical only when the
 * excerpt holds an @domain address or the domain itself; leak keywords bump one
 * level at most.
 */
function mentionSeverity({ matchedTerms, excerpt, domainName, customerTerms = [] }) {
  const text = String(excerpt || "");
  if (domainRegex(domainName).test(text)) return "critical";
  const customer = new Set(customerTerms.map((t) => t.toLowerCase()));
  let level = matchedTerms.some((t) => customer.has(String(t).toLowerCase())) ? "high" : "medium";
  if (KEYWORDS.test(text)) level = bump(level);
  return level;
}

/**
 * Pure diff of mention candidates against stored mentions. A changed excerpt
 * re-raises even a dismissed mention; an unchanged one is silent.
 * @returns {{ upserts: object[], events: object[] }}
 */
function diffMentions(previous, candidates, now) {
  const prevByRef = new Map(previous.map((m) => [m.sourceRef, m]));
  const upserts = [];
  const events = [];
  for (const c of candidates) {
    const excerptHash = c.excerptHash || hashExcerpt(c.excerpt);
    const prev = prevByRef.get(c.sourceRef);
    if (prev && prev.excerptHash === excerptHash) continue;
    const next = prev
      ? {
          ...prev,
          excerpt: c.excerpt,
          excerptHash,
          matchedTerms: c.matchedTerms,
          severity: compare(c.severity, prev.severity) > 0 ? c.severity : prev.severity,
          lastSeenAt: now,
          state: "open",
        }
      : {
          source: c.source,
          sourceRef: c.sourceRef,
          excerpt: c.excerpt,
          excerptHash,
          matchedTerms: c.matchedTerms,
          severity: c.severity,
          firstSeenAt: now,
          lastSeenAt: now,
          state: "open",
        };
    upserts.push(next);
    events.push({
      sourceRef: c.sourceRef,
      kind: "leak_mention",
      severity: c.severity,
      payload: leakEventPayload(c),
    });
  }
  return { upserts, events };
}

/**
 * Mention candidates for stored dark web items. The excerpt is redacted before
 * anything uses it, so the hash, the stored text, the event payload and the
 * severity all see the same onion-free string.
 * @param {any} domain
 * @param {any[]} items
 * @param {string[]} [terms]
 * @returns {import("./mention-writer").MentionCandidate[]}
 */
function candidatesForItems(domain, items, terms = watchTerms(domain)) {
  const customerTerms = domain.terms || [];
  const customer = new Set(customerTerms.map((t) => String(t).toLowerCase()));
  const out = [];
  for (const item of items) {
    // Redact before slicing, so a window edge can never leave half an address. A
    // Telegram title is the start of the post, so only the body is searched.
    const title = item.sourceKind === "telegram" ? "" : redactOnion(item.title);
    const clean = { ...item, title, body: redactOnion(item.body) };
    const m = matchPage(clean, terms, domain.name);
    if (!m) continue;
    const excerpt = m.excerpt;
    let severity;
    if (item.sourceKind === "ransomlook") {
      const hit =
        domainRegex(domain.name).test(excerpt) ||
        m.matchedTerms.some((t) => customer.has(String(t).toLowerCase()));
      severity = hit ? "critical" : "high";
    } else {
      severity = mentionSeverity({
        matchedTerms: m.matchedTerms,
        excerpt,
        domainName: domain.name,
        customerTerms,
      });
    }
    /** @type {import("./mention-writer").MentionCandidate} */
    const candidate = {
      source: mentionSourceFor(item),
      sourceRef: itemRef(item),
      excerpt,
      matchedTerms: m.matchedTerms,
      severity,
    };
    const link = itemLink(item);
    if (link) candidate.link = link;
    // Web and onion pages are dynamic; their counters must not re-raise a mention.
    if (item.sourceKind === "web" || item.sourceKind === "onion") {
      candidate.excerptHash = pageExcerptHash(excerpt);
    }
    out.push(candidate);
  }
  return out;
}

/**
 * @typedef {{ domain: any, terms: string[], since: Date | null, models: any, fetchImpl?: Function, buckets?: any, cache?: any }} SourceArgs
 * @typedef {{ name: string, find: (args: SourceArgs) => Promise<object[]> }} LeakSource
 */

/** Crawled dark-web pages newer than `since`, matched in Mongo first, excerpted in JS. */
/** @type {LeakSource} */
const darkwebPagesSource = {
  name: "darkweb",
  async find({ domain, terms, since, models }) {
    const alternation = [...terms, domain.name].map((t) => termRegex(t).source).join("|");
    const re = new RegExp(alternation, "i");
    const query = { $or: [{ title: re }, { body: re }] };
    if (since) query.crawledAt = { $gt: since };
    const pages = await models.DarkwebPage.find(query).sort({ crawledAt: -1 }).limit(500).lean();
    return candidatesForItems(domain, pages, terms);
  },
};

/** @type {LeakSource[]} */
const leakSources = [darkwebPagesSource];

/**
 * Run every leak source for a domain and persist mentions + events.
 * @param {any} domain
 * @param {{ models: any, now?: Date, since?: Date | null, baseline?: boolean, fetchImpl?: Function, buckets?: any, cache?: any }} opts
 * @returns {Promise<{ mentions: number, events: number }>}
 */
async function runLeaks(domain, opts) {
  const {
    models,
    now = new Date(),
    since = domain.lastWatchedAt || null,
    baseline = false,
    fetchImpl,
    buckets,
    cache,
  } = opts;
  const terms = watchTerms(domain);
  const candidates = [];
  for (const source of leakSources) {
    candidates.push(
      ...(await source.find({ domain, terms, since, models, fetchImpl, buckets, cache }))
    );
  }
  return writeMentions(domain, candidates, { models, now, baseline });
}

/**
 * Match a batch of new items against every watched domain (suppliers excluded)
 * and persist the mentions. Used by the source job.
 * @param {any[]} items
 * @param {{ models: any, now?: Date }} opts
 * @returns {Promise<{ mentions: number, events: number }>}
 */
async function matchItemsForAllDomains(items, { models, now = new Date() }) {
  const total = { mentions: 0, events: 0 };
  if (!items.length) return total;
  const domains = await models.Domain.find({ kind: { $ne: "supplier" } }).lean();
  for (const domain of domains) {
    const r = await writeMentions(domain, candidatesForItems(domain, items), {
      models,
      now,
      baseline: !domain.baselineDoneAt,
    });
    total.mentions += r.mentions;
    total.events += r.events;
  }
  return total;
}

module.exports = {
  candidatesForItems,
  matchItemsForAllDomains,
  termRegex,
  matchPage,
  mentionSeverity,
  diffMentions,
  leakSources,
  runLeaks,
  hashExcerpt,
};
