const { Router } = require("express");
const mongoose = require("mongoose");
const { DarkwebSource, DarkwebPage } = require("../models");
const { detectKind } = require("../services/darkweb/kinds");
const { leakSourceLabel } = require("../lib/leak-sources");

const router = Router();

const TITLE_MAX = 120;
const SEARCH_MIN = 2;
const SEARCH_MAX = 200;
const RESULTS = 50;
const EXCERPT = 240;

/** Page kinds use `ransomlook`; customers see it as ransomware. */
const kindLabel = (/** @type {string} */ kind) =>
  leakSourceLabel(kind === "ransomlook" ? "ransomware" : kind);

/** @param {string} s */
function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Text around the first match, or the start of the text when only the title matched.
 * @param {string} body
 * @param {RegExp} re
 */
function excerptAround(body, re) {
  const text = String(body || "")
    .replace(/\s+/g, " ")
    .trim();
  const hit = re.exec(text);
  const start = hit ? Math.max(0, hit.index - 80) : 0;
  const cut = text.slice(start, start + EXCERPT);
  return `${start > 0 ? "…" : ""}${cut}${start + EXCERPT < text.length ? "…" : ""}`;
}

/** @param {import("express").Response} res @param {number} status @param {{ error?: string, url?: string, title?: string }} [form] */
async function renderSources(res, status, form = {}) {
  const sources = await DarkwebSource.find({}).sort({ builtin: -1, createdAt: 1 }).lean();
  const kept = await DarkwebPage.aggregate([{ $group: { _id: "$sourceUrl", n: { $sum: 1 } } }]);
  const keptBy = new Map(kept.map((k) => [k._id, k.n]));
  res.status(status).render("admin/sources", {
    title: "Sources",
    active: "admin-sources",
    crumbs: ["Admin", "Sources"],
    sources: sources.map((s) => ({
      ...s,
      kindLabel: kindLabel(s.kind),
      kept: keptBy.get(s.url) || 0,
    })),
    error: form.error || "",
    form: { url: form.url || "", title: form.title || "" },
  });
}

router.get("/sources", async (_req, res, next) => {
  try {
    await renderSources(res, 200);
  } catch (err) {
    next(err);
  }
});

router.post("/sources", async (req, res, next) => {
  try {
    const url = String(req.body.url || "");
    const title = String(req.body.title || "")
      .trim()
      .slice(0, TITLE_MAX);
    const found = detectKind(url);
    if ("error" in found) return await renderSources(res, 400, { error: found.error, url, title });
    if (await DarkwebSource.exists({ url: found.url })) {
      return await renderSources(res, 400, {
        error: "That source is already in the list.",
        url,
        title,
      });
    }
    await DarkwebSource.create({
      url: found.url,
      kind: found.kind,
      ...(found.channel ? { channel: found.channel } : {}),
      title,
      enabled: true,
      nextReadAt: new Date(),
      addedBy: req.user._id,
    });
    res.redirect("/admin/sources");
  } catch (err) {
    next(err);
  }
});

/** Loads `:id` as a source or hands the request to the 404 handler. */
router.param("id", (req, _res, next, id) => {
  if (!mongoose.isValidObjectId(id)) return next("router");
  next();
});

for (const [action, enabled] of /** @type {const} */ ([
  ["enable", true],
  ["disable", false],
])) {
  router.post(`/sources/:id/${action}`, async (req, res, next) => {
    try {
      const r = await DarkwebSource.updateOne({ _id: req.params.id }, { $set: { enabled } });
      if (!r.matchedCount) return next();
      res.redirect("/admin/sources");
    } catch (err) {
      next(err);
    }
  });
}

router.post("/sources/:id/delete", async (req, res, next) => {
  try {
    const source = await DarkwebSource.findById(req.params.id);
    if (!source) return next();
    if (source.builtin) {
      return await renderSources(res, 400, {
        error: "The built-in source can be disabled, not deleted.",
      });
    }
    await DarkwebPage.deleteMany({ sourceUrl: source.url });
    await source.deleteOne();
    res.redirect("/admin/sources");
  } catch (err) {
    next(err);
  }
});

/** Every stored item, raw text and page url included: operator only. */
router.get("/search", async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    let error = "";
    /** @type {any[]} */
    let items = [];
    if (req.query.q !== undefined) {
      if (q.length < SEARCH_MIN) error = `Type at least ${SEARCH_MIN} characters.`;
      else if (q.length > SEARCH_MAX) error = `Use at most ${SEARCH_MAX} characters.`;
      else {
        const re = new RegExp(escapeRegex(q), "i");
        const pages = await DarkwebPage.find({ $or: [{ title: re }, { body: re }] })
          .sort({ crawledAt: -1 })
          .limit(RESULTS)
          .lean();
        items = pages.map((p) => ({
          title: p.title,
          kindLabel: kindLabel(p.sourceKind || "onion"),
          crawledAt: p.crawledAt,
          pageUrl: p.pageUrl,
          excerpt: excerptAround(p.body, re),
        }));
      }
    }
    res.status(error ? 400 : 200).render("admin/search", {
      title: "Search",
      active: "admin-search",
      crumbs: ["Admin", "Search"],
      q,
      error,
      items,
      searched: req.query.q !== undefined && !error,
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
