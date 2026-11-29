const { Router } = require("express");
const { z } = require("zod");
const { isValidObjectId } = require("mongoose");
const { requireAuth } = require("../middleware/session");
const { Domain, Sighting, User } = require("../models");
const { byWorst } = require("../lib/view-helpers");
const { buildCard, loadScreenshot } = require("../services/briefing/card");
const { renderPdf } = require("../services/briefing/pdf");

const router = Router();
router.use(requireAuth);

/** ?lang= value → the card languages, in page order. Anything else is English. */
const LANG_SETS = { en: ["en"], fr: ["fr"], both: ["en", "fr"] };
const langKey = (q) => (Object.hasOwn(LANG_SETS, String(q)) ? String(q) : "en");

// Until ratings land (feature #7), a lure worth a card is an open high or critical sighting.
const LURE_SEVERITIES = ["high", "critical"];

const reportToBody = z.object({
  reportTo: z.string().trim().max(120, "Keep the contact to 120 characters.").default(""),
});

async function listView(req, extra = {}) {
  const userId = req.user._id;
  const all = req.query.all === "1";
  const [sightings, domains] = await Promise.all([
    Sighting.find({
      userId,
      state: "open",
      ...(all ? {} : { severity: { $in: LURE_SEVERITIES } }),
    })
      .sort({ lastSeenAt: -1 })
      .limit(500)
      .lean(),
    Domain.find({ userId }).select({ name: 1 }).lean(),
  ]);
  const names = new Map(domains.map((d) => [String(d._id), d.name]));
  return {
    title: "Staff briefings",
    active: "briefings",
    crumbs: ["Watch", "Staff briefings"],
    rows: sightings
      .filter((s) => names.has(String(s.domainId)))
      .sort(byWorst)
      .map((s) => ({ ...s, domainName: names.get(String(s.domainId)) })),
    all,
    reportTo: req.user.briefingReportTo || "",
    notice: req.query.saved ? "Contact saved. New cards name it." : null,
    error: null,
    ...extra,
  };
}

router.get("/", async (req, res, next) => {
  try {
    res.render("briefing/index", await listView(req));
  } catch (err) {
    next(err);
  }
});

router.post("/report-to", async (req, res, next) => {
  try {
    const parsed = reportToBody.safeParse(req.body || {});
    if (!parsed.success) {
      const view = await listView(req, { error: parsed.error.issues[0].message });
      return res.status(400).render("briefing/index", { ...view, reportTo: req.body?.reportTo });
    }
    const value = parsed.data.reportTo;
    await User.updateOne(
      { _id: req.user._id },
      value ? { $set: { briefingReportTo: value } } : { $unset: { briefingReportTo: 1 } }
    );
    return res.redirect("/briefings?saved=1");
  } catch (err) {
    return next(err);
  }
});

/** The caller's open sighting and its domain, built into one card per language; else 404. */
async function loadCards(req, res, next) {
  try {
    if (!isValidObjectId(req.params.sid)) return next();
    const userId = req.user._id;
    const sighting = await Sighting.findOne({ _id: req.params.sid, userId, state: "open" }).lean();
    if (!sighting) return next();
    const domain = await Domain.findOne({ _id: sighting.domainId, userId }).lean();
    if (!domain) return next();
    const key = langKey(req.query.lang);
    const screenshot = await loadScreenshot(sighting);
    const now = new Date();
    res.locals.briefing = {
      key,
      sighting,
      cards: LANG_SETS[key].map((lang) =>
        buildCard({ sighting, domain, user: req.user, lang, now, screenshot })
      ),
    };
    return next();
  } catch (err) {
    return next(err);
  }
}

const LANG_LINKS = [
  { key: "en", label: "English" },
  { key: "fr", label: "Français" },
];

router.get("/:sid", loadCards, (req, res, next) => {
  if (!res.locals.briefing) return next();
  const { key, sighting, cards } = res.locals.briefing;
  res.set("Cache-Control", "private, no-store");
  return res.render("briefing/card", {
    layout: false,
    cards,
    key,
    base: `/briefings/${sighting._id}`,
    langLinks: [...LANG_LINKS, { key: "both", label: cards[0].t.both }].filter(
      (l) => l.key !== key
    ),
  });
});

router.get("/:sid/pdf", loadCards, async (req, res, next) => {
  try {
    if (!res.locals.briefing) return next();
    const { key, sighting, cards } = res.locals.briefing;
    const pdf = await renderPdf(cards);
    const name = String(sighting.lookalike).replace(/[^a-z0-9.-]/g, "_");
    res.set({
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="staff-briefing-${name}-${LANG_SETS[key].join("-")}.pdf"`,
      "Cache-Control": "private, no-store",
    });
    return res.send(pdf);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
