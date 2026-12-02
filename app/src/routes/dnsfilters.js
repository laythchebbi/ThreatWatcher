const path = require("node:path");
const { Router } = require("express");
const mongoose = require("mongoose");
const { env } = require("../config");
const logger = require("../logger");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { Sighting, Domain } = require("../models");
const DnsFilterEntry = require("../models/dnsFilterEntry");
const service = require("../services/dnsfilter/service");
const guards = require("../services/dnsfilter/guards");
const { recent } = require("../services/dnsfilter/audit");
const { API, KINDS } = require("../services/dnsfilter/providers");
const { byWorst } = require("../lib/view-helpers");

/**
 * DNS-filter push (spec 2026-11-29-dns-filter-design.md). `feed` is mounted by app.js ahead of
 * the request logger, because the feed token is part of its path.
 */
const router = Router();
const feed = Router();

const HOUR_MS = 3600 * 1000;

const REFUSALS = {
  ...guards.REASONS,
  not_confirmed: "Tick the box to confirm that this lookalike is malicious.",
  not_found: "That lookalike is not one of yours.",
  sighting_closed: "That lookalike was dismissed or ignored; reopen it first.",
  bad_days: "Choose an expiry of 1 to 90 days.",
  bad_warn: "Choose a warning period of 0 to 72 hours.",
  cap_reached: "You have reached the number of live blocks this account can hold.",
  already_blocked: "That lookalike already has a live block.",
  bad_field: "Check the ids and the key: one does not have the vendor's format.",
  disconnecting: "That filter is still being disconnected; try again in a minute.",
  not_connected: "That filter is not connected.",
  unknown_provider: "Unknown filter.",
};

const DONE = {
  scheduled: "Block scheduled. It starts after the warning period; an email has the details.",
  cancelled: "Block cancelled. Nothing was sent to any filter.",
  removed: "Block removed. It leaves every filter within a minute.",
  renewed: "Expiry updated.",
  connected: "Filter connected. The next minute's run checks the credentials.",
  disconnecting:
    "Disconnecting: our entries are removed first, then the credentials are forgotten.",
  defaults: "Defaults saved.",
  partners: "Partner list saved.",
};

const STATE_LABELS = {
  pending: "Waiting",
  active: "Blocking",
  removing: "Removing",
  removed: "Removed",
  cancelled: "Cancelled",
};
const TARGET_LABELS = {
  pending: "queued",
  pushed: "added",
  preexisting: "already there (not ours)",
  failed: "failed",
  removing: "removing",
  removed: "removed",
};

// ----- feeds: no session, token in the path, never logged ------------------------------------

const feedLimit = rateLimit({ max: 60, windowMs: 60_000, key: (req) => `dnsfeed:${req.ip}` });

async function serveFeed(req, res, next, which) {
  const started = Date.now();
  try {
    const cfg = await service.byToken(req.params.token);
    if (!cfg) {
      res.status(404).type("text/plain").send("Not found\n");
    } else {
      const now = new Date();
      res.set("cache-control", "no-store");
      const origin = typeof req.query.origin === "string" ? req.query.origin : undefined;
      if (which === "rpz") res.type("text/dns").send(await service.rpzFor(cfg, now, { origin }));
      else res.json(await service.feedFor(cfg, now));
      await service.notePull(cfg, which, now);
    }
    logger.info(
      {
        url: `/dns-filters/feed/[token]/${which}`,
        status: res.statusCode,
        ms: Date.now() - started,
      },
      "dns filter feed"
    );
  } catch (err) {
    next(err);
  }
}

feed.get("/:token/rpz.zone", feedLimit, (req, res, next) => serveFeed(req, res, next, "rpz"));
feed.get("/:token/windows.json", feedLimit, (req, res, next) =>
  serveFeed(req, res, next, "windows")
);

// ----- signed-in pages ---------------------------------------------------------------------

router.use(requireAuth);

const perUser = rateLimit({
  max: 120,
  windowMs: HOUR_MS,
  key: (req) => `user:${req.user._id}:dnsfilter`,
});

const notFound = (res) =>
  res.status(404).render("error", {
    title: "Not found",
    status: 404,
    message: "That lookalike is not one of yours.",
  });

const validId = (id) => mongoose.isValidObjectId(id) && String(id).length === 24;

function providerView(cfg) {
  return KINDS.map((kind) => {
    const c = (cfg && cfg[kind]) || {};
    return {
      kind,
      label: API[kind].label,
      connected: service.connected(cfg, kind),
      disconnecting: Boolean(c.disconnecting),
      ids:
        kind === "cloudflare"
          ? { accountId: c.accountId, listId: c.listId }
          : kind === "umbrella"
            ? { listId: c.listId }
            : { profile: c.profile },
      lastOkAt: c.lastOkAt,
      lastError: c.lastError,
      pausedUntil: c.pausedUntil,
    };
  });
}

async function renderIndex(req, res, status, extra = {}) {
  const userId = req.user._id;
  const cfg = await service.getConfig(userId);
  const entries = await DnsFilterEntry.find({ userId }).sort({ createdAt: -1 }).limit(100).lean();
  const liveHosts = new Set(
    entries.filter((e) => ["pending", "active", "removing"].includes(e.state)).map((e) => e.host)
  );
  const domains = new Map(
    (await Domain.find({ userId }, { name: 1 }).lean()).map((d) => [String(d._id), d.name])
  );
  const open = (await Sighting.find({ userId, state: "open" }).limit(500).lean())
    .filter((s) => !liveHosts.has(s.lookalike))
    .sort(byWorst)
    .slice(0, 50)
    .map((s) => ({ ...s, domainName: domains.get(String(s.domainId)) }));
  res.status(status).render("dns-filters/index", {
    title: "DNS filters",
    active: "dnsfilters",
    crumbs: ["Watch", "DNS filters"],
    cfg,
    providers: providerView(cfg),
    entries,
    open,
    audit: await recent(userId, 100),
    stateLabels: STATE_LABELS,
    targetLabels: TARGET_LABELS,
    baseUrl: env.BASE_URL,
    feedToken: null,
    notice: DONE[String(req.query.done || "")] || null,
    error: null,
    ...extra,
  });
}

router.get("/", async (req, res, next) => {
  try {
    await renderIndex(req, res, 200);
  } catch (err) {
    next(err);
  }
});

async function confirmPage(req, res, status, error = null, values = {}) {
  const sighting = validId(req.params.sightingId)
    ? await Sighting.findOne({ _id: req.params.sightingId, userId: req.user._id }).lean()
    : null;
  if (!sighting) return notFound(res);
  const cfg = await service.getConfig(req.user._id);
  const domain = await Domain.findOne({ _id: sighting.domainId }, { name: 1 }).lean();
  const now = new Date();
  const activatesAt = new Date(now.getTime() + cfg.warnHours * HOUR_MS);
  return res.status(status).render("dns-filters/confirm", {
    title: "Confirm a DNS block",
    active: "dnsfilters",
    crumbs: ["Watch", "DNS filters", "Confirm"],
    sighting,
    domainName: domain && domain.name,
    places: service.placesFor(cfg),
    warnHours: cfg.warnHours,
    activatesAt,
    days: values.days || cfg.days,
    error,
  });
}

router.get("/block/:sightingId", async (req, res, next) => {
  try {
    await confirmPage(req, res, 200);
  } catch (err) {
    next(err);
  }
});

router.post("/block/:sightingId", perUser, async (req, res, next) => {
  try {
    if (!validId(req.params.sightingId)) return notFound(res);
    const r = await service.confirm(req.user, {
      sightingId: req.params.sightingId,
      days: req.body.days,
      confirmed: req.body.confirm === "yes",
    });
    if (r.ok) return res.redirect("/dns-filters?done=scheduled");
    if (r.reason === "not_found") return notFound(res);
    return confirmPage(req, res, 400, REFUSALS[r.reason] || "That block was refused.", req.body);
  } catch (err) {
    return next(err);
  }
});

router.post("/entries/:id/cancel", perUser, async (req, res, next) => {
  try {
    if (!validId(req.params.id)) return res.redirect("/dns-filters");
    const r = await service.cancel(req.user, req.params.id);
    const done = r.ok && r.entry.state === "cancelled" ? "cancelled" : "removed";
    return res.redirect(r.ok ? `/dns-filters?done=${done}` : "/dns-filters");
  } catch (err) {
    return next(err);
  }
});

router.post("/entries/:id/renew", perUser, async (req, res, next) => {
  try {
    if (!validId(req.params.id)) return res.redirect("/dns-filters");
    const r = await service.renew(req.user, req.params.id, req.body.days);
    return res.redirect(r.ok ? "/dns-filters?done=renewed" : "/dns-filters");
  } catch (err) {
    return next(err);
  }
});

router.post("/providers/:kind", perUser, async (req, res, next) => {
  try {
    const r = await service.connect(req.user, req.params.kind, req.body || {});
    if (r.ok) return res.redirect("/dns-filters?done=connected");
    return renderIndex(req, res, 400, { error: REFUSALS[r.reason] || "Not saved." });
  } catch (err) {
    return next(err);
  }
});

router.post("/providers/:kind/disconnect", perUser, async (req, res, next) => {
  try {
    const r = await service.disconnect(req.user, req.params.kind);
    if (r.ok) return res.redirect("/dns-filters?done=disconnecting");
    return renderIndex(req, res, 400, { error: REFUSALS[r.reason] || "Not changed." });
  } catch (err) {
    return next(err);
  }
});

router.post("/defaults", perUser, async (req, res, next) => {
  try {
    const r = await service.setDefaults(req.user, req.body);
    if (r.ok) return res.redirect("/dns-filters?done=defaults");
    return renderIndex(req, res, 400, { error: REFUSALS[r.reason] });
  } catch (err) {
    return next(err);
  }
});

router.post("/partners", perUser, async (req, res, next) => {
  try {
    const r = await service.setPartners(req.user, req.body.partners);
    if (!r.rejected.length) return res.redirect("/dns-filters?done=partners");
    return renderIndex(req, res, 400, {
      error: `Saved, except these, which are not domain names: ${r.rejected.join(", ")}`,
    });
  } catch (err) {
    return next(err);
  }
});

// The customer-side files, by fixed name only (no path from the request reaches the disk).
const SCRIPTS = path.join(__dirname, "../../scripts");
const DOWNLOADS = {
  "Sync-ThreatWatcherDnsPolicy.ps1": ["windows-dns/Sync-ThreatWatcherDnsPolicy.ps1", "text/plain"],
  "dns-config.example.json": ["windows-dns/dns-config.example.json", "application/json"],
  "windows-dns-README.md": ["windows-dns/README.md", "text/markdown"],
  "rpz-README.md": ["rpz/README.md", "text/markdown"],
};

router.get("/downloads/:name", (req, res, next) => {
  const hit = Object.prototype.hasOwnProperty.call(DOWNLOADS, req.params.name)
    ? DOWNLOADS[req.params.name]
    : null;
  if (!hit) return next();
  res.type(hit[1]);
  return res.download(path.join(SCRIPTS, hit[0]), req.params.name, (err) => {
    if (err && !res.headersSent) next(err);
  });
});

// Shown once: the page renders the URLs directly instead of redirecting.
router.post("/feed-token", perUser, async (req, res, next) => {
  try {
    const token = await service.rotateToken(req.user);
    return renderIndex(req, res, 200, { feedToken: token });
  } catch (err) {
    return next(err);
  }
});

module.exports = { router, feed };
