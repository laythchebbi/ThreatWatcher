const { Router } = require("express");
const { z } = require("zod");
const { env } = require("../config");
const { requireAuth, requireVerified } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { IntelFeed } = require("../models");
const { SEVERITIES } = require("../models/sighting");
const feeds = require("../services/intel/feeds");
const box = require("../services/intel/secret-box");
const { parseConfig } = require("../services/intel/sentinel-config");

/** Settings → Feeds: the TAXII collection and the Sentinel connection (feature #12). */

const router = Router();
router.use(requireAuth);

const perUser = (action, max) =>
  rateLimit({ max, windowMs: 60 * 60 * 1000, key: (req) => `user:${req.user._id}:${action}` });

const apiRoot = () => `${env.BASE_URL.replace(/\/$/, "")}/taxii2/feed/`;

const NOTICES = {
  scope: "Minimum severity saved.",
  sentinel: "Sentinel connection saved. The next push runs within five minutes.",
  removed: "Sentinel connection removed.",
  revoked: "Feed token deleted. Pollers using it now get 401.",
};

async function render(req, res, status, extra = {}) {
  const feed = await feeds.getOrCreate(req.user._id);
  /** @type {any} */
  const s = feed.sentinel || {};
  res.status(status).render("settings/feeds", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "feeds",
    error: null,
    notice: NOTICES[String(req.query.saved || "")] || null,
    newToken: null,
    apiRoot: apiRoot(),
    feed,
    severities: SEVERITIES,
    values: {
      tenantId: s.tenantId || "",
      clientId: s.clientId || "",
      workspaceId: s.workspaceId || "",
      ingestEndpoint: s.ingestEndpoint || "",
      dcrImmutableId: s.dcrImmutableId || "",
      streamName: s.streamName || "Custom-ThreatWatcherEvents",
      eventsEnabled: Boolean(s.eventsEnabled),
      indicatorsEnabled: Boolean(s.indicatorsEnabled),
    },
    hasSecret: Boolean(s.secretSealed),
    secretReadable: Boolean(box.open(s.secretSealed)),
    ...extra,
  });
}

const page = (fn) => (req, res, next) => Promise.resolve(fn(req, res)).catch(next);

router.get(
  "/",
  page((req, res) => render(req, res, 200))
);

router.post(
  "/taxii/token",
  requireVerified,
  perUser("feed-token", 10),
  page(async (req, res) => {
    const feed = await feeds.getOrCreate(req.user._id);
    const newToken = await feeds.issueToken(feed);
    res.set("Cache-Control", "no-store");
    // The token box says "copy it now"; no second banner.
    return render(req, res, 200, { newToken, notice: null });
  })
);

router.post(
  "/taxii/revoke",
  page(async (req, res) => {
    await feeds.revokeToken(await feeds.getOrCreate(req.user._id));
    res.redirect("/settings/feeds?saved=revoked");
  })
);

const scopeBody = z.object({ minSeverity: z.enum(SEVERITIES) });

router.post(
  "/scope",
  requireVerified,
  page(async (req, res) => {
    const parsed = scopeBody.safeParse(req.body);
    if (!parsed.success)
      return render(req, res, 400, { error: "Choose a severity from the list." });
    const feed = await feeds.getOrCreate(req.user._id);
    await IntelFeed.updateOne(
      { _id: feed._id },
      { $set: { minSeverity: parsed.data.minSeverity } }
    );
    return res.redirect("/settings/feeds?saved=scope");
  })
);

router.post(
  "/sentinel",
  requireVerified,
  perUser("feed-sentinel", 30),
  page(async (req, res) => {
    const parsed = parseConfig(req.body);
    if (!parsed.success) {
      return render(req, res, 400, { error: parsed.error.issues[0].message, values: req.body });
    }
    const v = parsed.data;
    const feed = await feeds.getOrCreate(req.user._id);
    /** @type {any} */
    const prev = feed.sentinel || {};
    const secret = v.clientSecret ? v.clientSecret.trim() : "";
    if (!secret && !box.open(prev.secretSealed)) {
      return render(req, res, 400, { error: "Enter the client secret.", values: req.body });
    }
    /** @type {Record<string, any>} */
    const $set = {
      "sentinel.tenantId": v.tenantId,
      "sentinel.clientId": v.clientId,
      "sentinel.workspaceId": v.workspaceId,
      "sentinel.ingestEndpoint": v.ingestEndpoint,
      "sentinel.dcrImmutableId": v.dcrImmutableId,
      "sentinel.streamName": v.streamName,
      "sentinel.eventsEnabled": v.eventsEnabled,
      "sentinel.indicatorsEnabled": v.indicatorsEnabled,
    };
    if (secret) $set["sentinel.secretSealed"] = box.seal(secret);
    /** @type {Record<string, 1>} */
    const $unset = {};
    // A new destination starts from scratch: everything goes to the new place.
    if (prev.workspaceId && prev.workspaceId !== v.workspaceId)
      $unset["sentinel.indicatorCursor"] = 1;
    if (
      (prev.ingestEndpoint && prev.ingestEndpoint !== v.ingestEndpoint) ||
      (prev.dcrImmutableId && prev.dcrImmutableId !== v.dcrImmutableId) ||
      (prev.streamName && prev.streamName !== v.streamName)
    ) {
      $unset["sentinel.eventCursor"] = 1;
    }
    await IntelFeed.updateOne(
      { _id: feed._id },
      { $set, ...(Object.keys($unset).length ? { $unset } : {}) }
    );
    return res.redirect("/settings/feeds?saved=sentinel");
  })
);

router.post(
  "/sentinel/remove",
  page(async (req, res) => {
    const feed = await feeds.getOrCreate(req.user._id);
    await IntelFeed.updateOne({ _id: feed._id }, { $unset: { sentinel: 1 } });
    res.redirect("/settings/feeds?saved=removed");
  })
);

module.exports = router;
