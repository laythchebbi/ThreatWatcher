const { Router } = require("express");
const { requireAuth } = require("../middleware/session");
const { Mention, Domain, DarkwebSource } = require("../models");
const { LEAK_SOURCES } = require("../lib/leak-sources");
const { isOnionHost, redactOnion } = require("../services/darkweb/refs");

const router = Router();

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * The link a customer may follow: https only, never an onion host or a URL that
 * carries an onion address. Checked at render time even though stored links are
 * safe by construction.
 * @param {string | undefined} link
 */
function safeLink(link) {
  try {
    const u = new URL(String(link));
    if (u.protocol !== "https:" || isOnionHost(u.hostname)) return null;
    return redactOnion(u.href) === u.href ? u.href : null;
  } catch {
    return null;
  }
}

/**
 * Source kinds counted in the coverage line: only kinds that have a reader. Legacy
 * `forum` and `other` rows are never read, so they are not counted.
 */
const COVERAGE_KIND = {
  ransomlook: "ransomware",
  telegram: "telegram",
  web: "web",
  onion: "onion",
};

/** The customer's own open leak mentions, filtered by source and a literal search. */
router.get("/", requireAuth, async (req, res, next) => {
  try {
    const userId = req.user._id;
    const q = String(req.query.q || "").trim();
    const searching = q.length >= 2 && q.length <= 200;
    const source = LEAK_SOURCES.includes(String(req.query.source)) ? String(req.query.source) : "";
    /** @type {Record<string, unknown>} */
    const filter = { userId, state: "open" };
    if (source) filter.source = source;
    if (searching) {
      const re = new RegExp(escapeRegex(q), "i");
      filter.$or = [{ excerpt: re }, { matchedTerms: re }];
    }
    const [mentions, domains, sources] = await Promise.all([
      Mention.find(filter).sort({ firstSeenAt: -1 }).limit(100).lean(),
      Domain.find({ userId }, { name: 1 }).lean(),
      DarkwebSource.find(
        { enabled: true, kind: { $in: Object.keys(COVERAGE_KIND) } },
        { kind: 1 }
      ).lean(),
    ]);
    const domainNames = new Map(domains.map((d) => [String(d._id), d.name]));
    /** @type {Record<string, number>} */
    const coverage = { ransomware: 0, telegram: 0, web: 0, onion: 0 };
    for (const s of sources) coverage[COVERAGE_KIND[s.kind]] += 1;
    res.render("dark-web", {
      title: "Dark web",
      active: "darkweb",
      crumbs: ["Watch", "Dark web"],
      mentions: mentions.map((m) => ({
        ...m,
        excerpt: redactOnion(m.excerpt),
        domainName: domainNames.get(String(m.domainId)),
        openUrl: m.source === "onion" || m.source === "darkweb" ? null : safeLink(m.link),
        isOnion: m.source === "onion" || m.source === "darkweb",
      })),
      q: searching ? q : "",
      source,
      leakSources: LEAK_SOURCES,
      sourceTotal: sources.length,
      coverage,
      showCredit: mentions.some((m) => m.source === "ransomware"),
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
