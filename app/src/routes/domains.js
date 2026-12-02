const { Router } = require("express");
const { env } = require("../config");
const { requireAuth, requireVerified } = require("../middleware/session");
const validate = require("../middleware/validate");
const { domainBody } = require("../schemas/domain");
const { termSchema, tooCommon, MAX_TERMS } = require("../schemas/terms");
const { DarkwebPage, Mention } = require("../models");
const { Domain, Sighting, Event, TakedownCase } = require("../models");
const { byWorst, sevRank } = require("../lib/view-helpers");
const { nextTarget, ensureTargets } = require("../services/targets");
const { directSendFix } = require("../services/watch/direct-send");
const { contactsView } = require("../services/contacts/links");
const { campaignsFor } = require("../services/campaigns");
const { logAction } = require("../lib/action-log");
const ReachCheck = require("../models/reachCheck");
const M365Connection = require("../models/m365Connection");
const reachRunner = require("../services/reach/runner");
const reachText = require("../services/reach/messages");
const { CLAIM_EXPIRY_MS } = require("../services/watch/scheduler");

const router = Router();
router.use(requireAuth);

const NOTICES = {
  verified: "Email verified.",
  verify: "Verify your email to add domains.",
  domain_limit: `You can watch up to ${env.MAX_DOMAINS_PER_ACCOUNT} domains for now.`,
  domain_exists: "That domain is already watched.",
  term_invalid: "Brand terms are 4 to 40 characters.",
  term_limit: `Up to ${MAX_TERMS} brand terms per domain.`,
  term_common: "That term matches too many pages to be useful; pick something more specific.",
  hibp_key_invalid: "That does not look like a Have I Been Pwned API key.",
};

router.get("/", async (req, res, next) => {
  try {
    const userId = req.user._id;
    await ensureTargets(userId);
    const domains = await Domain.find({ userId, kind: { $ne: "supplier" } })
      .sort({ name: 1 })
      .lean();
    const counts = await Sighting.aggregate([
      { $match: { userId, state: "open" } },
      { $group: { _id: "$domainId", n: { $sum: 1 } } },
    ]);
    const open = new Map(counts.map((c) => [String(c._id), c.n]));
    res.render("domains", {
      title: "Domains",
      active: "domains",
      crumbs: ["Watch", "Domains"],
      domains: domains.map((d) => ({ ...d, openSightings: open.get(String(d._id)) || 0 })),
      limit: env.MAX_DOMAINS_PER_ACCOUNT,
      verified: Boolean(req.user.emailVerifiedAt),
      notice:
        NOTICES[
          String(
            req.query.verified ? "verified" : req.query.verify ? "verify" : req.query.error || ""
          )
        ] || null,
    });
  } catch (err) {
    next(err);
  }
});

router.post("/", requireVerified, validate(domainBody), async (req, res, next) => {
  try {
    const userId = req.user._id;
    const count = await Domain.countDocuments({ userId, kind: { $ne: "supplier" } });
    if (count >= env.MAX_DOMAINS_PER_ACCOUNT) return refuse(req, res, 422, "domain_limit");
    const existing = await Domain.findOne({ userId, name: req.body.name });
    if (existing) return refuse(req, res, 409, "domain_exists");
    await ensureTargets(userId);
    await Domain.create({
      userId,
      name: req.body.name,
      nextWatchAt: new Date(),
      target: await nextTarget(userId),
    });
    return res.redirect("/domains");
  } catch (err) {
    return next(err);
  }
});

/** JSON for API callers, a redirect with a notice for browser forms. */
function refuse(req, res, status, code) {
  if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains?error=${code}`);
  return res.status(status).json({ error: code });
}

/** Resolve :id to the caller's domain or 404. Used by every per-domain route. */
async function loadDomain(req, res, next) {
  try {
    const domain = await Domain.findOne({ _id: req.params.id, userId: req.user._id });
    if (!domain) return res.status(404).json({ error: "not_found" });
    req.domain = domain;
    return next();
  } catch (err) {
    return next(err);
  }
}

router.post("/:id/delete", loadDomain, async (req, res, next) => {
  try {
    const domainId = req.domain._id;
    await Promise.all([
      Sighting.deleteMany({ domainId }),
      Event.deleteMany({ domainId }),
      Mention.deleteMany({ domainId }),
      TakedownCase.deleteMany({ domainId }),
      require("../models/evidencePackage").deleteMany({ domainId }),
      ReachCheck.deleteMany({ domainId }),
      Domain.deleteOne({ _id: domainId }),
    ]);
    return res.redirect(req.domain.kind === "supplier" ? "/suppliers" : "/domains");
  } catch (err) {
    return next(err);
  }
});

const WEEK_MS = 7 * 24 * 3600_000;

/** A lock older than this was abandoned (crash mid-cycle); the scheduler re-takes it too. */
const lockHeld = (domain, now) =>
  Boolean(domain.watchingSince) && now - domain.watchingSince.getTime() < CLAIM_EXPIRY_MS;

/** "running", "queued" (due, waiting for the next scheduler tick) or null. */
function watchState(domain, now = Date.now()) {
  if (lockHeld(domain, now)) return "running";
  if (domain.nextWatchAt && domain.nextWatchAt.getTime() <= now) return "queued";
  return null;
}
const TAB_ORDER = ["new", "changed", "watched", "inactive", "ignored"];

/** New / Watched / Changed / Inactive / Ignored, per spec 7.6. */
function tabOf(sighting, changedIds, now) {
  if (sighting.state === "ignored") return "ignored";
  if (sighting.inactive) return "inactive";
  if (changedIds.has(String(sighting._id))) return "changed";
  if (now - new Date(sighting.firstSeenAt).getTime() < WEEK_MS) return "new";
  return "watched";
}

router.get("/:id", loadDomain, async (req, res, next) => {
  try {
    const isSupplier = req.domain.kind === "supplier";
    if (req.domain.target == null && !isSupplier) {
      await ensureTargets(req.user._id);
      req.domain = await Domain.findById(req.domain._id);
    }
    const domainId = req.domain._id;
    const now = Date.now();
    const [events, sightings, changed, mentions, allCampaigns, reachChecks, m365] =
      await Promise.all([
        Event.find({ domainId }).sort({ at: -1 }).limit(100).lean(),
        // severity is a string enum: sort by rank in JS, not by the string.
        Sighting.find({ domainId }).sort({ lastSeenAt: -1 }).lean(),
        Event.distinct("sightingId", {
          domainId,
          kind: "infra_changed",
          at: { $gte: new Date(now - WEEK_MS) },
        }),
        Mention.find({ domainId }).sort({ firstSeenAt: -1 }).limit(50).lean(),
        campaignsFor(req.user._id),
        ReachCheck.find({ domainId }).lean(),
        M365Connection.exists({ userId: req.user._id }),
      ]);
    const contacts = await contactsView(
      { userId: req.user._id, domainId, mentions },
      { Sighting, Domain }
    );
    // Mail campaigns (shared tenant) that include one of this domain's lookalikes.
    const names = new Set(sightings.map((s) => s.lookalike));
    const campaigns = allCampaigns.filter((c) => c.lookalikes.some((n) => names.has(n)));
    const campaignOf = Object.fromEntries(campaigns.map((c) => [c.tenantId, c]));
    const changedIds = new Set(changed.map(String));
    const tabs = { new: [], watched: [], changed: [], inactive: [], ignored: [] };
    for (const s of sightings) tabs[tabOf(s, changedIds, now)].push(s);
    for (const list of Object.values(tabs)) list.sort(byWorst);
    // Open on the tab that holds the worst open sighting; Watched when nothing is open.
    const openTab = TAB_ORDER.filter((k) => k !== "ignored" && k !== "inactive").reduce(
      (best, k) => {
        const worst = Math.max(
          -1,
          ...tabs[k].filter((s) => s.state === "open").map((s) => sevRank(s.severity))
        );
        return worst > best.worst ? { tab: k, worst } : best;
      },
      { tab: "watched", worst: -1 }
    ).tab;
    const watching = watchState(req.domain);
    res.render("domain", {
      title: req.domain.name,
      watching,
      active: isSupplier ? "suppliers" : "domains",
      crumbs: ["Watch", isSupplier ? "Suppliers" : "Domains", req.domain.name],
      domain: req.domain,
      isSupplier,
      events,
      tabs,
      tabOrder: TAB_ORDER,
      openTab,
      counts: Object.fromEntries(Object.entries(tabs).map(([k, v]) => [k, v.length])),
      mentions,
      directSendFix,
      contacts,
      campaigns,
      campaignOf,
      reach: {
        checks: new Map(reachChecks.map((c) => [String(c.sightingId), c])),
        connected: Boolean(m365),
        isStale: (c) => reachRunner.isStale(c),
        summary: reachText.summary,
        errorText: reachText.errorText,
      },
    });
  } catch (err) {
    next(err);
  }
});

router.post("/:id/terms", loadDomain, async (req, res, next) => {
  try {
    const parsed = termSchema.safeParse(req.body?.term);
    if (!parsed.success) return refuse(req, res, 400, "term_invalid");
    if (/** @type {string[]} */ (req.domain.terms || []).length >= MAX_TERMS)
      return refuse(req, res, 422, "term_limit");
    if (await tooCommon(parsed.data, { DarkwebPage })) return refuse(req, res, 422, "term_common");
    await Domain.updateOne({ _id: req.domain._id }, { $addToSet: { terms: parsed.data } });
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains/${req.domain._id}`);
    return res.json({ ok: true, term: parsed.data });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/terms/delete", loadDomain, async (req, res, next) => {
  try {
    await Domain.updateOne(
      { _id: req.domain._id },
      { $pull: { terms: String(req.body?.term || "").toLowerCase() } }
    );
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains/${req.domain._id}`);
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/hibp", loadDomain, async (req, res, next) => {
  try {
    const apiKey = String(req.body?.apiKey || "").trim();
    if (!/^[A-Za-z0-9]{16,128}$/.test(apiKey)) return refuse(req, res, 400, "hibp_key_invalid");
    await Domain.updateOne(
      { _id: req.domain._id },
      { $set: { hibp: { apiKey, lastBreachSeen: null, error: null } } }
    );
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains/${req.domain._id}`);
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/hibp/delete", loadDomain, async (req, res, next) => {
  try {
    await Domain.updateOne({ _id: req.domain._id }, { $unset: { hibp: 1 } });
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains/${req.domain._id}`);
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
});

const MENTION_TRANSITIONS = {
  dismiss: (m) => ({ state: "dismissed", dismissedAtSeverity: m.severity }),
  reopen: () => ({ state: "open" }),
};

router.post("/:id/mentions/:mid/:action(dismiss|reopen)", loadDomain, async (req, res, next) => {
  try {
    const mention = await Mention.findOne({ _id: req.params.mid, domainId: req.domain._id });
    if (!mention) return res.status(404).json({ error: "not_found" });
    const patch = MENTION_TRANSITIONS[req.params.action](mention);
    await Mention.updateOne({ _id: mention._id }, { $set: patch });
    await logAction({
      userId: req.domain.userId,
      domainId: req.domain._id,
      subject: "mention",
      subjectId: mention._id,
      label: mention.sourceRef,
      action: req.params.action,
    });
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/domains/${req.domain._id}`);
    return res.json({ ok: true, state: patch.state });
  } catch (err) {
    return next(err);
  }
});

/** Polled by the domain page while a watch runs (public/js/app.js); no page reload. */
router.get("/:id/status", loadDomain, async (req, res, next) => {
  try {
    const watching = watchState(req.domain);
    // With ?since (when the page started waiting), brief what the watch found meanwhile.
    const since = req.query.since ? new Date(String(req.query.since)) : null;
    let found = null;
    if (since && !Number.isNaN(since.getTime()) && !watching) {
      const events = await Event.find(
        { domainId: req.domain._id, at: { $gte: since } },
        { kind: 1, severity: 1, "payload.lookalike": 1 }
      ).lean();
      const urgent = new Set(
        events
          .filter((e) => e.severity === "critical" || e.severity === "high")
          .map((e) => e.payload?.lookalike || String(e._id))
      );
      found = {
        events: events.length,
        newLookalikes: events.filter((e) => e.kind === "new_lookalike").length,
        urgent: urgent.size,
      };
    }
    res.json({
      watching,
      lastWatchedAt: req.domain.lastWatchedAt || null,
      nextWatchAt: req.domain.nextWatchAt || null,
      found,
    });
  } catch (err) {
    next(err);
  }
});

router.post("/:id/scan", loadDomain, async (req, res, next) => {
  try {
    // Only an idle domain (or an abandoned lock) is queued. Clearing a live lock let the
    // scheduler start a second, overlapping watch that recorded every event twice.
    const now = new Date();
    await Domain.updateOne(
      {
        _id: req.domain._id,
        $or: [
          { watchingSince: null },
          { watchingSince: { $lt: new Date(now.getTime() - CLAIM_EXPIRY_MS) } },
        ],
      },
      { $set: { nextWatchAt: now, watchingSince: null } }
    );
    return res.redirect(`/domains/${req.domain._id}`);
  } catch (err) {
    return next(err);
  }
});

const TRANSITIONS = {
  dismiss: (s) => ({ state: "dismissed", dismissedAtSeverity: s.severity }),
  ignore: () => ({ state: "ignored" }),
  reopen: () => ({ state: "open" }),
};

router.post(
  "/:id/sightings/:sid/:action(dismiss|ignore|reopen)",
  loadDomain,
  async (req, res, next) => {
    try {
      const sighting = await Sighting.findOne({ _id: req.params.sid, domainId: req.domain._id });
      if (!sighting) return res.status(404).json({ error: "not_found" });
      const patch = TRANSITIONS[req.params.action](sighting);
      await Sighting.updateOne({ _id: sighting._id }, { $set: patch });
      await logAction({
        userId: req.domain.userId,
        domainId: req.domain._id,
        subject: "sighting",
        subjectId: sighting._id,
        label: sighting.lookalike,
        action: req.params.action,
      });
      if (req.accepts(["json", "html"]) === "html")
        return res.redirect(`/domains/${req.domain._id}`);
      return res.json({ ok: true, state: patch.state });
    } catch (err) {
      return next(err);
    }
  }
);

module.exports = router;
module.exports.loadDomain = loadDomain;
