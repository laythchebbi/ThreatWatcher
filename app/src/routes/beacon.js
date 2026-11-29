// Clone beacon: the public asset endpoint and the settings page
// (spec docs/superpowers/specs/2026-11-29-clone-beacon-design.md).
const { Router } = require("express");
const { isValidObjectId } = require("mongoose");
const { env } = require("../config");
const logger = require("../logger");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { Beacon, BeaconHit, Domain } = require("../models");
const beacon = require("../services/beacon");
const { normaliseAllowed } = require("../services/beacon/classify");
const { snippets } = require("../services/beacon/snippets");

const GIF = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
const CSS = Buffer.from("/* */\n");
const FILE_RE = /^([A-Za-z0-9_-]{32})\.(gif|css)$/;

/** Public: GET /s/<token>.gif|css. Mounted before the session so no cookie is read or set. */
const publicRouter = Router();

publicRouter.get("/s/:file", async (req, res, next) => {
  const m = FILE_RE.exec(req.params.file);
  if (!m) return next();
  try {
    await beacon.recordHit({ token: m[1], headers: req.headers, ip: req.ip || "" });
  } catch (err) {
    // The customer's page must never break because recording failed.
    logger.warn({ err: { message: /** @type {Error} */ (err).message } }, "beacon record failed");
  }
  const body = m[2] === "gif" ? GIF : CSS;
  res.removeHeader("ETag");
  res.set({
    "Content-Type": m[2] === "gif" ? "image/gif" : "text/css; charset=utf-8",
    "Content-Length": String(body.length),
    "Cache-Control": "no-store, max-age=0",
    Pragma: "no-cache",
    Expires: "0",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Referrer-Policy": "no-referrer",
  });
  return res.status(200).end(body);
});

/** Signed in: /settings/beacon. */
const settingsRouter = Router();
settingsRouter.use(requireAuth);

const perUser = rateLimit({
  max: 30,
  windowMs: 60 * 60 * 1000,
  key: (req) => `user:${req.user._id}:beacon`,
});

const NOTICES = {
  created: "Beacon created. Put one of the snippets on your login pages.",
  saved: "Allowed hosts saved.",
  rotated: "New token made. The old snippet no longer reports; replace it on your pages.",
  allowed: "Host allowed. Its sighting is dismissed.",
};

async function render(req, res, status = 200, error = null, draft = null) {
  const userId = req.user._id;
  const [domains, beacons, hits] = await Promise.all([
    Domain.find({ userId, kind: { $ne: "supplier" } }, { name: 1, target: 1 })
      .sort({ name: 1 })
      .lean(),
    Beacon.find({ userId }).lean(),
    BeaconHit.find({ userId }).sort({ lastSeenAt: -1 }).limit(500).lean(),
  ]);
  const byDomain = new Map(beacons.map((b) => [String(b.domainId), b]));
  const rows = domains.map((d) => {
    const b = byDomain.get(String(d._id)) || null;
    return {
      domain: d,
      beacon: b,
      snippet: b ? snippets(env.BASE_URL, b.token) : null,
      hits: b ? hits.filter((h) => String(h.beaconId) === String(b._id)) : [],
      draft: draft && b && String(draft.beaconId) === String(b._id) ? draft.text : null,
    };
  });
  res.status(status).render("settings/beacon", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings", "Clone beacon"],
    section: "beacon",
    rows,
    error,
    notice: NOTICES[String(req.query.created ? "created" : req.query.done || "")] || null,
  });
}

const notFound = (res) =>
  res.status(404).render("error", { title: "Not found", status: 404, message: "No such beacon." });

settingsRouter.get("/", async (req, res, next) => {
  try {
    await render(req, res);
  } catch (err) {
    next(err);
  }
});

settingsRouter.post("/:domainId/create", perUser, async (req, res, next) => {
  try {
    if (!isValidObjectId(req.params.domainId)) return notFound(res);
    const domain = await Domain.findOne({ _id: req.params.domainId, userId: req.user._id });
    if (!domain) return notFound(res);
    await beacon.createBeacon(req.user._id, domain);
    return res.redirect("/settings/beacon?created=1");
  } catch (err) {
    return next(err);
  }
});

/** Load the signed-in user's beacon from :id, or answer 404. */
async function own(req, res) {
  if (!isValidObjectId(req.params.id)) return null;
  return Beacon.findOne({ _id: req.params.id, userId: req.user._id });
}

settingsRouter.post("/:id/allowed", perUser, async (req, res, next) => {
  try {
    const b = await own(req, res);
    if (!b) return notFound(res);
    const parsed = normaliseAllowed(String(req.body.hosts || ""));
    if ("message" in parsed)
      return render(req, res, 400, parsed.message, { beaconId: b._id, text: req.body.hosts });
    await beacon.setAllowed(req.user._id, b._id, parsed.hosts);
    return res.redirect("/settings/beacon?done=saved");
  } catch (err) {
    return next(err);
  }
});

settingsRouter.post("/:id/rotate", perUser, async (req, res, next) => {
  try {
    const b = await own(req, res);
    if (!b) return notFound(res);
    await beacon.rotateToken(req.user._id, b._id);
    return res.redirect("/settings/beacon?done=rotated");
  } catch (err) {
    return next(err);
  }
});

settingsRouter.post("/:id/allow/:hitId", perUser, async (req, res, next) => {
  try {
    const b = await own(req, res);
    if (!b || !isValidObjectId(req.params.hitId)) return notFound(res);
    if (!(await beacon.allowHost(req.user._id, b._id, req.params.hitId))) return notFound(res);
    return res.redirect("/settings/beacon?done=allowed");
  } catch (err) {
    return next(err);
  }
});

module.exports = { publicRouter, settingsRouter };
