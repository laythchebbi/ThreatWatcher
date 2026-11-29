const { Router } = require("express");
const { requireAuth } = require("../middleware/session");
const { Sighting, Event, Mention } = require("../models");
const { loadDomain } = require("./domains");
const { buildDossier } = require("../services/dossier/build");
const { renderDossierPdf } = require("../services/dossier/pdf");

/** Domain recovery dossier for one open lookalike, as a page and as a PDF (feature 24). */
const router = Router();
router.use(requireAuth);

async function load(req) {
  const sighting = await Sighting.findOne({ _id: req.params.sid, domainId: req.domain._id }).lean();
  if (!sighting) return { status: 404 };
  if (sighting.state !== "open") return { status: 409 };
  const [events, mentions] = await Promise.all([
    Event.find({ sightingId: sighting._id }).sort({ at: 1 }).limit(500).lean(),
    Mention.find({ domainId: req.domain._id }).sort({ firstSeenAt: -1 }).limit(500).lean(),
  ]);
  const lang = req.query.lang === "fr" ? "fr" : "en";
  return {
    sighting,
    dossier: buildDossier({
      domain: req.domain,
      sighting,
      events,
      mentions,
      lang,
      now: new Date(),
    }),
  };
}

function refuse(req, res, status) {
  if (status === 409 && req.accepts(["json", "html"]) === "html")
    return res.redirect(`/domains/${req.domain._id}`);
  return res.status(status).json({ error: status === 404 ? "not_found" : "not_open" });
}

router.get("/:id/sightings/:sid/dossier", loadDomain, async (req, res, next) => {
  try {
    const r = await load(req);
    if (!r.dossier) return refuse(req, res, r.status);
    const base = `/domains/${req.domain._id}/sightings/${r.sighting._id}/dossier`;
    const lang = r.dossier.lang;
    return res.render("dossier", {
      title: r.dossier.titleFor,
      active: "domains",
      crumbs: ["Watch", "Domains", req.domain.name, "Dossier"],
      d: r.dossier,
      pdfHref: `${base}.pdf?lang=${lang}`,
      otherHref: `${base}?lang=${lang === "fr" ? "en" : "fr"}`,
      backHref: `/domains/${req.domain._id}`,
    });
  } catch (err) {
    return next(err);
  }
});

router.get("/:id/sightings/:sid/dossier.pdf", loadDomain, async (req, res, next) => {
  try {
    const r = await load(req);
    if (!r.dossier) return refuse(req, res, r.status);
    const { buffer } = await renderDossierPdf(r.dossier);
    const file = `dossier-${r.sighting.lookalike.replace(/[^a-z0-9.-]/g, "_")}-${r.dossier.lang}.pdf`;
    res.set({
      "content-type": "application/pdf",
      "content-disposition": `attachment; filename="${file}"`,
      "cache-control": "private, no-store",
    });
    return res.send(buffer);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
