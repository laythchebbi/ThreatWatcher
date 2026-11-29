const { Router } = require("express");
const { requireAuth } = require("../middleware/session");
const { Domain, AiWatchState, AiWatchRun } = require("../models");
const { aiWatchConfig } = require("../services/aiwatch/config");
const { enabledProviders } = require("../services/aiwatch/providers");
const { requestRun } = require("../services/aiwatch/scheduler");
const { extractPhones } = require("../services/aiwatch/extract");

const router = Router();
router.use(requireAuth);

const NOTICES = {
  queued: "Queued. The run starts within five minutes.",
  too_soon: "One manual run a day at most. The weekly run still happens on schedule.",
  phones_saved: "Your numbers are saved.",
};
const MAX_KNOWN_PHONES = 20;
const VERDICT_ORDER = ["sighting", "unregistered", "unknown", "common", "owned"];

router.get("/", async (req, res, next) => {
  try {
    const userId = req.user._id;
    const cfg = aiWatchConfig();
    const providers = enabledProviders(cfg).map((p) => ({ id: p.id, model: p.model }));
    const domains = await Domain.find({ userId, kind: { $ne: "supplier" } })
      .sort({ name: 1 })
      .lean();
    const ids = domains.map((d) => d._id);
    const [states, runs] = await Promise.all([
      AiWatchState.find({ domainId: { $in: ids } }).lean(),
      AiWatchRun.aggregate([
        { $match: { domainId: { $in: ids } } },
        { $sort: { startedAt: -1 } },
        { $group: { _id: "$domainId", run: { $first: "$$ROOT" } } },
      ]),
    ]);
    const stateBy = new Map(states.map((s) => [String(s.domainId), s]));
    const runBy = new Map(runs.map((r) => [String(r._id), r.run]));
    res.render("ai-watch", {
      title: "AI answers",
      active: "aiwatch",
      crumbs: ["Watch", "AI answers"],
      providers,
      capUsd: cfg.AI_WATCH_MAX_USD_PER_RUN,
      intervalDays: cfg.AI_WATCH_INTERVAL_DAYS,
      notice: NOTICES[String(req.query.notice || "")] || null,
      rows: domains.map((d) => {
        const run = runBy.get(String(d._id)) || null;
        if (run) {
          run.hosts = [...(run.hosts || [])].sort(
            (a, b) =>
              VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict) ||
              a.host.localeCompare(b.host)
          );
        }
        return { domain: d, state: stateBy.get(String(d._id)) || null, run };
      }),
    });
  } catch (err) {
    next(err);
  }
});

/** :id is the caller's own domain, or 404. */
async function loadDomain(req, res, next) {
  try {
    const domain = await Domain.findOne({ _id: req.params.id, userId: req.user._id }).lean();
    if (!domain) return res.status(404).json({ error: "not_found" });
    req.domain = domain;
    await AiWatchState.updateOne(
      { domainId: domain._id },
      { $setOnInsert: { userId: domain.userId, nextRunAt: new Date() } },
      { upsert: true }
    );
    return next();
  } catch (err) {
    return next(err);
  }
}

router.post("/:id/run", loadDomain, async (req, res, next) => {
  try {
    const ok = await requestRun(req.domain._id);
    return res.redirect(303, `/ai-watch?notice=${ok ? "queued" : "too_soon"}`);
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/phones", loadDomain, async (req, res, next) => {
  try {
    const lines = String(req.body.phones || "")
      .slice(0, 2000)
      .split(/\r?\n/);
    const phones = [...new Set(lines.flatMap((l) => extractPhones(l)))].slice(0, MAX_KNOWN_PHONES);
    await AiWatchState.updateOne({ domainId: req.domain._id }, { $set: { knownPhones: phones } });
    return res.redirect(303, "/ai-watch?notice=phones_saved");
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
