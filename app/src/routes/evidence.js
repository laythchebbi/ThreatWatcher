const { Router } = require("express");
const { requireAuth, requireVerified } = require("../middleware/session");
const logger = require("../logger");
const { Sighting } = require("../models");
const EvidencePackage = require("../models/evidencePackage");
const evidence = require("../services/evidence/package");
const { loadDomain } = require("./domains");

/** Evidence packages per sighting, mounted under /domains. Spec: 2026-11-29-evidence-package-design.md */

const router = Router();
const STALE_MS = 10 * 60 * 1000;
const MAX_IN_FLIGHT_PER_USER = 2;

let deps = null; // null = evidence.defaultDeps(), read at build time
const inFlight = new Set();

async function loadSighting(req, res, next) {
  try {
    const sighting = await Sighting.findOne({
      _id: req.params.sid,
      domainId: req.domain._id,
    }).lean();
    if (!sighting) return res.status(404).json({ error: "not_found" });
    /** @type {any} */ (req).sighting = sighting;
    return next();
  } catch (err) {
    return next(err);
  }
}

const chain = [requireAuth, loadDomain, loadSighting];
/** @returns {any} the sighting loadSighting put on the request */
const sightingOf = (req) => /** @type {any} */ (req).sighting;
const base = (req) => `/domains/${req.domain._id}/sightings/${sightingOf(req)._id}/evidence`;

/** A build that never finished (process restart) is reported as failed. */
async function expireStale(sightingId, now = Date.now()) {
  await EvidencePackage.updateMany(
    { sightingId, status: "building", requestedAt: { $lt: new Date(now - STALE_MS) } },
    { $set: { status: "failed", error: "interrupted" } }
  );
}

const NOTICES = {
  busy: "A capture is already running for this lookalike.",
  limit: "Two captures are already running on this account. Try again when one finishes.",
};

router.get("/:id/sightings/:sid/evidence", ...chain, async (req, res, next) => {
  try {
    await expireStale(sightingOf(req)._id);
    const packages = await EvidencePackage.find({ sightingId: sightingOf(req)._id })
      .select("-files.data")
      .sort({ requestedAt: -1 })
      .limit(50)
      .lean();
    if (req.accepts(["html", "json"]) === "json")
      return res.json({
        packages: packages.map((p) => ({
          id: p._id,
          status: p.status,
          requestedAt: p.requestedAt,
          sealedAt: p.sealedAt,
          manifestSha256: p.manifestSha256,
        })),
      });
    return res.render("evidence", {
      title: `Evidence: ${sightingOf(req).lookalike}`,
      active: "domains",
      crumbs: ["Watch", "Domains", req.domain.name, "Evidence"],
      domain: req.domain,
      sighting: sightingOf(req),
      packages,
      base: base(req),
      verified: Boolean(req.user.emailVerifiedAt),
      building: packages.some((p) => p.status === "building"),
      notice: NOTICES[String(req.query.error || "")] || null,
    });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/sightings/:sid/evidence", ...chain, requireVerified, async (req, res, next) => {
  try {
    const wantsHtml = req.accepts(["json", "html"]) === "html";
    const refuse = (status, code) =>
      wantsHtml
        ? res.redirect(303, `${base(req)}?error=${code}`)
        : res.status(status).json({ error: code });
    await expireStale(sightingOf(req)._id);
    if (await EvidencePackage.exists({ sightingId: sightingOf(req)._id, status: "building" }))
      return refuse(409, "busy");
    const running = await EvidencePackage.countDocuments({
      userId: req.user._id,
      status: "building",
    });
    if (running >= MAX_IN_FLIGHT_PER_USER) return refuse(429, "limit");
    let pkg;
    try {
      pkg = await evidence.startPackage({
        user: req.user,
        domain: req.domain,
        sighting: sightingOf(req),
      });
    } catch (err) {
      if (err.code === 11000) return refuse(409, "busy"); // a parallel request won the race
      throw err;
    }
    const job = evidence
      .buildPackage(pkg._id, deps || evidence.defaultDeps())
      .catch((err) => logger.error({ err: { message: err.message } }, "evidence build crashed"))
      .finally(() => inFlight.delete(job));
    inFlight.add(job);
    if (wantsHtml) return res.redirect(303, base(req));
    return res.status(202).json({ id: pkg._id, status: "building" });
  } catch (err) {
    return next(err);
  }
});

router.get("/:id/sightings/:sid/evidence/:pid/download", ...chain, async (req, res, next) => {
  try {
    // Express sends HEAD here too; a link checker must not leave a download in the custody log.
    if (req.method !== "GET") return res.set("Allow", "GET").status(405).end();
    const owned = await EvidencePackage.exists({
      _id: req.params.pid,
      sightingId: sightingOf(req)._id,
    });
    if (!owned) return res.status(404).json({ error: "not_found" });
    const done = await evidence.recordDownload(req.params.pid, req.user.email);
    if (!done) return res.status(409).json({ error: "not_ready" });
    res.set({
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="${done.pkg.folder}.zip"`,
      "Content-Length": String(done.zip.length),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    return res.end(done.zip);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
/** Tests: replace the collectors and TSA, and wait for background builds. */
module.exports._setDeps = (d) => {
  deps = d;
};
module.exports._settled = () => Promise.all([...inFlight]);
