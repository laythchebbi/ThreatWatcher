const fs = require("node:fs");
const path = require("node:path");
const { Router } = require("express");
const { z } = require("zod");
const { env } = require("../config");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { Domain, Sighting } = require("../models");
const BlockEntry = require("../models/blockEntry");
const BlockAudit = require("../models/blockAudit");
const BlockConfig = require("../models/blockConfig");
const svc = require("../services/blocking/service");
const guards = require("../services/blocking/guards");
const feed = require("../services/blocking/feed");
const { audit } = require("../services/blocking/audit");
const blockingConfig = require("../services/blocking/config");
const { byWorst } = require("../lib/view-helpers");

const router = Router();
const SCRIPT = path.join(__dirname, "../../scripts/m365/Sync-ThreatWatcherBlockList.ps1");

const NOTICES = {
  pending:
    "Block confirmed. It becomes active after the warning period; you can cancel it until then.",
  cancelled: "Block cancelled before it became active.",
  removed:
    "Block removed. Defender indicators are deleted within a few minutes; the feed drops it now.",
  renewed: "Expiry updated.",
  partners: "Partner list saved.",
  warn: "Warning period saved.",
  defender: "Defender settings saved.",
  defender_ok: "Defender answered: the app can get a token for your tenant.",
  invalid_tenant: "The tenant ID is a GUID such as 8f2b1c6e-1a2b-4c3d-9e8f-0a1b2c3d4e5f.",
  invalid_days: "Choose an expiry between 1 and 90 days.",
  invalid_hours: "Choose a warning period between 0 and 72 hours.",
  not_found: "That block does not exist.",
  not_pending: "Only a pending block can be cancelled.",
  not_active: "Only an active block can be removed; cancel a pending one instead.",
  not_live: "That block was already removed.",
};

const ERRORS = {
  ...guards.REASONS,
  not_confirmed: "Tick the box to confirm this lookalike is malicious.",
  not_found: "That lookalike is not one of yours.",
  sighting_closed: "That lookalike is dismissed or ignored; reopen it first.",
  invalid_days: "Choose an expiry between 1 and 90 days.",
  invalid_url: "The page URL must be on the lookalike itself, http or https, without a port.",
  duplicate: "That lookalike is already blocked or pending.",
};

// ---- Feed: no session, the token is the credential. ----

const feedLimit = rateLimit({
  max: 120,
  windowMs: 60 * 60 * 1000,
  key: (req) => `feed:${req.ip}`,
});

/** Active entries with the protected domain's name, for the feed and the page. */
async function liveEntries(userId, statuses) {
  const [entries, domains] = await Promise.all([
    BlockEntry.find({ userId, status: { $in: statuses } })
      .sort({ activateAt: 1 })
      .lean(),
    Domain.find({ userId }).select("name").lean(),
  ]);
  const names = new Map(domains.map((d) => [String(d._id), d.name]));
  return entries.map((e) => ({ ...e, domainName: names.get(String(e.domainId)) }));
}

/** The bearer token from `Authorization: Bearer <token>`, or "". */
function bearer(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{1,64})$/.exec(String(req.headers.authorization || ""));
  return m ? m[1] : "";
}

// The token comes in a header, never the path: request logs and proxies record paths, and the
// logger redacts `authorization`.
router.get("/feed", feedLimit, async (req, res, next) => {
  try {
    const cfg = await svc.findByFeedToken(bearer(req));
    if (!cfg) return res.status(401).json({ error: "unauthorized" });
    const key = feed.signingKey();
    if (!key) return res.status(503).json({ error: "feed_not_configured" });
    const now = new Date();
    const [entries, lists] = await Promise.all([
      liveEntries(cfg.userId, ["active"]),
      svc.protectedLists(cfg.userId),
    ]);
    // A host that became a watched or partner domain since the last cleanup never goes out.
    const payload = feed.buildPayload({
      account: String(cfg.userId),
      entries: entries.filter((e) => guards.checkHost(e.host, lists).ok),
      protectedDomains: [...lists.own, ...lists.partners],
      now,
    });
    const last = cfg.feed?.lastPulledAt;
    await BlockConfig.updateOne({ _id: cfg._id }, { $set: { "feed.lastPulledAt": now } });
    if (!last || last.toISOString().slice(0, 10) !== now.toISOString().slice(0, 10)) {
      await audit(cfg.userId, {
        actor: "feed",
        action: "feed_pull",
        detail: { entries: payload.entries.length },
        at: now,
      });
    }
    res.set("cache-control", "no-store");
    return res.json(feed.signFeed(payload, key));
  } catch (err) {
    return next(err);
  }
});

// ---- Everything else needs a signed-in user. ----

router.use(requireAuth);

const perUser = (action, max) =>
  rateLimit({
    max,
    windowMs: 60 * 60 * 1000,
    key: (req) => `user:${req.user._id}:block:${action}`,
  });

function consentUrl() {
  const id = blockingConfig.get().BLOCK_MDE_CLIENT_ID;
  return id
    ? `https://login.microsoftonline.com/common/oauth2/authorize?prompt=consent&client_id=${id}&response_type=code&sso_reload=true`
    : null;
}

async function indexLocals(req, extra = {}) {
  const userId = req.user._id;
  const [cfg, live, auditRows, open] = await Promise.all([
    svc.getConfig(userId),
    liveEntries(userId, svc.LIVE),
    BlockAudit.find({ userId }).sort({ at: -1, _id: -1 }).limit(100).lean(),
    Sighting.find({ userId, state: "open" })
      .select("lookalike severity domainId lastSeenAt")
      .lean(),
  ]);
  const liveHosts = new Set(live.map((e) => e.host));
  const candidates = open
    .filter((s) => !liveHosts.has(s.lookalike))
    .sort(byWorst)
    .slice(0, 25);
  const key = feed.signingKey();
  return {
    title: "Blocking",
    active: "blocking",
    crumbs: ["Watch", "Blocking"],
    cfg,
    live,
    auditRows,
    candidates,
    jwk: key ? feed.publicJwk(key) : null,
    mdeConfigured: Boolean(consentUrl()),
    consentUrl: consentUrl(),
    feedToken: null,
    feedUrl: `${env.BASE_URL}/blocking/feed`,
    notice: NOTICES[String(req.query.notice || "")] || null,
    error: null,
    ...extra,
  };
}

router.get("/", async (req, res, next) => {
  try {
    res.render("blocking/index", await indexLocals(req));
  } catch (err) {
    next(err);
  }
});

async function confirmLocals(req, sighting, extra = {}) {
  const [cfg, lists, domain] = await Promise.all([
    svc.getConfig(req.user._id),
    svc.protectedLists(req.user._id),
    Domain.findById(sighting.domainId).select("name").lean(),
  ]);
  const check = guards.checkHost(sighting.lookalike, lists);
  const now = new Date();
  return {
    title: "Confirm block",
    active: "blocking",
    crumbs: ["Watch", "Blocking", "Confirm"],
    sighting,
    domainName: domain?.name || "",
    refusal: check.ok ? null : guards.REASONS[check.reason],
    closed: sighting.state !== "open",
    warnHours: cfg.warnHours,
    activateAt: new Date(now.getTime() + cfg.warnHours * 3600_000),
    defenderOn: Boolean(cfg.defender?.enabled && cfg.defender?.tenantId),
    feedOn: Boolean(cfg.feed?.tokenHash),
    values: { days: "30", url: "" },
    error: null,
    ...extra,
  };
}

async function findOwnSighting(req, id) {
  const oid = String(id || "");
  if (!/^[0-9a-f]{24}$/i.test(oid)) return null;
  return Sighting.findOne({ _id: oid, userId: req.user._id }).lean();
}

router.get("/confirm/:sightingId", async (req, res, next) => {
  try {
    const sighting = await findOwnSighting(req, req.params.sightingId);
    if (!sighting) return next();
    return res.render("blocking/confirm", await confirmLocals(req, sighting));
  } catch (err) {
    return next(err);
  }
});

const entryBody = z.object({
  sightingId: z.string().max(64),
  days: z.string().max(4).default("30"),
  url: z.string().trim().max(400).optional(),
  confirmed: z.literal("yes").optional(),
});

router.post("/entries", perUser("confirm", 30), async (req, res, next) => {
  try {
    const parsed = entryBody.safeParse(req.body);
    if (!parsed.success) return res.redirect("/blocking");
    const { sightingId, days, url, confirmed } = parsed.data;
    const r = await svc.confirmBlock(req.user, {
      sightingId,
      days,
      url: url || undefined,
      confirmed: confirmed === "yes",
    });
    if (r.ok) return res.redirect("/blocking?notice=pending");
    const sighting = await findOwnSighting(req, sightingId);
    if (!sighting) return next();
    return res.status(400).render(
      "blocking/confirm",
      await confirmLocals(req, sighting, {
        error: ERRORS[r.reason] || "That block was refused.",
        values: { days, url: url || "" },
      })
    );
  } catch (err) {
    return next(err);
  }
});

const ACTIONS = {
  cancel: (req) => svc.cancelBlock(req.user, req.params.id),
  remove: (req) => svc.removeBlock(req.user, req.params.id),
  renew: (req) => svc.renewBlock(req.user, req.params.id, String(req.body.days || "")),
};
const DONE = { cancel: "cancelled", remove: "removed", renew: "renewed" };

router.post(
  "/entries/:id/:action(cancel|remove|renew)",
  perUser("entry", 60),
  async (req, res, next) => {
    try {
      const action = req.params.action;
      const r = await ACTIONS[action](req);
      return res.redirect(`/blocking?notice=${r === "ok" ? DONE[action] : r}`);
    } catch (err) {
      return next(err);
    }
  }
);

router.post("/partners", perUser("settings", 30), async (req, res, next) => {
  try {
    const r = await svc.setPartners(req.user, String(req.body.partners || "").slice(0, 5000));
    if (r.invalid.length) {
      return res.status(400).render(
        "blocking/index",
        await indexLocals(req, {
          error: `Not saved as domains: ${r.invalid.slice(0, 5).join(", ")}. The others were saved.`,
        })
      );
    }
    return res.redirect("/blocking?notice=partners");
  } catch (err) {
    return next(err);
  }
});

router.post("/warn", perUser("settings", 30), async (req, res, next) => {
  try {
    const r = await svc.setWarnHours(req.user, String(req.body.hours || ""));
    return res.redirect(`/blocking?notice=${r === "ok" ? "warn" : r}`);
  } catch (err) {
    return next(err);
  }
});

router.post("/defender", perUser("settings", 30), async (req, res, next) => {
  try {
    const r = await svc.setDefender(req.user, {
      tenantId: String(req.body.tenantId || ""),
      enabled: req.body.enabled === "on",
    });
    return res.redirect(`/blocking?notice=${r === "ok" ? "defender" : r}`);
  } catch (err) {
    return next(err);
  }
});

router.post("/defender/test", perUser("defender-test", 10), async (req, res, next) => {
  try {
    const cfg = await svc.getConfig(req.user._id);
    const c = blockingConfig.get();
    const { createDefenderClient } = require("../services/blocking/defender");
    const client = createDefenderClient({
      clientId: c.BLOCK_MDE_CLIENT_ID,
      clientSecret: c.BLOCK_MDE_CLIENT_SECRET,
    });
    const now = new Date();
    try {
      await client.token(cfg.defender?.tenantId);
      await BlockConfig.updateOne(
        { _id: cfg._id },
        { $set: { "defender.checkedAt": now }, $unset: { "defender.lastError": 1 } }
      );
      await audit(req.user._id, {
        actor: "user",
        action: "defender_test",
        detail: { ok: true },
        at: now,
      });
      return res.redirect("/blocking?notice=defender_ok");
    } catch (err) {
      const code = err?.code || "error";
      await BlockConfig.updateOne({ _id: cfg._id }, { $set: { "defender.lastError": code } });
      await audit(req.user._id, {
        actor: "user",
        action: "defender_test",
        detail: { ok: false, code, message: String(err?.message || "").slice(0, 200) },
        at: now,
      });
      return res.status(400).render(
        "blocking/index",
        await indexLocals(req, {
          error: `Defender check failed: ${String(err?.message || code)}`,
        })
      );
    }
  } catch (err) {
    return next(err);
  }
});

// Rendered, not redirected: the token must not end up in a URL or the browser history.
router.post("/feed/token", perUser("feed-token", 10), async (req, res, next) => {
  try {
    const token = await svc.rotateFeedToken(req.user);
    res.set("cache-control", "no-store");
    return res.render("blocking/index", await indexLocals(req, { feedToken: token }));
  } catch (err) {
    return next(err);
  }
});

router.get("/script", (_req, res) => {
  res.set("content-type", "text/plain; charset=utf-8");
  res.set("content-disposition", 'attachment; filename="Sync-ThreatWatcherBlockList.ps1"');
  res.send(fs.readFileSync(SCRIPT, "utf8"));
});

router.get("/script/config.json", (req, res) => {
  const key = feed.signingKey();
  res.set("content-disposition", 'attachment; filename="threatwatcher-block.json"');
  res.json({
    FeedUrl: `${env.BASE_URL}/blocking/feed`,
    FeedToken: "<paste the feed token shown once on the Blocking page>",
    AccountId: String(req.user._id),
    PublicKey: key ? feed.publicJwk(key) : null,
    AppId: "<Entra application (client) ID in your tenant>",
    Organization: "<yourtenant>.onmicrosoft.com",
    CertificateThumbprint: "<thumbprint of the app's certificate in Cert:\\CurrentUser\\My>",
    ProtectedDomains: [],
    StatePath: "C:\\ProgramData\\ThreatWatcher\\state.json",
    LogPath: "C:\\ProgramData\\ThreatWatcher\\sync.log",
    MaxNewPerRun: 60,
    MaxExpiryDays: 90,
  });
});

module.exports = router;
