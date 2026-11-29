// Settings → Check page (feature 19): the owner's lists and link for the public page.
const { Router } = require("express");
const { env } = require("../config");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const CheckPage = require("../models/checkPage");
const svc = require("../services/check/page");

const router = Router();
router.use(requireAuth);

const perUser = (action, max) =>
  rateLimit({ max, windowMs: 60 * 60 * 1000, key: (req) => `user:${req.user._id}:${action}` });

/** Render the settings page; `values` are the form fields to show. */
async function show(req, res, status, extra = {}) {
  const page = await svc.getOrCreate(req.user._id);
  const values = extra.values || {
    enabled: page.enabled,
    displayName: page.displayName || req.user.company || "",
    ownedDomains: (page.saved ? page.ownedDomains : await svc.suggestedDomains(req.user._id)).join(
      "\n"
    ),
    ownedPhones: page.ownedPhones.join("\n"),
    impostorPhones: page.impostorPhones.join("\n"),
  };
  res.status(status).render("settings/check", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "check",
    error: null,
    notice: null,
    page,
    publicUrl: `${env.BASE_URL.replace(/\/$/, "")}/check/${page.slug}`,
    reports: await svc.latestReports(req.user._id),
    verified: Boolean(req.user.emailVerifiedAt),
    ...extra,
    values,
  });
}

router.get("/", async (req, res, next) => {
  try {
    await show(req, res, 200, {
      notice: req.query.saved
        ? "Saved."
        : req.query.link
          ? "New link issued. The old one no longer works."
          : null,
    });
  } catch (err) {
    next(err);
  }
});

router.post("/", perUser("check-save", 60), async (req, res, next) => {
  try {
    const parsed = svc.parseForm(req.body);
    const values = {
      enabled: req.body.enabled === "on",
      displayName: String(req.body.displayName || ""),
      ownedDomains: String(req.body.ownedDomains || ""),
      ownedPhones: String(req.body.ownedPhones || ""),
      impostorPhones: String(req.body.impostorPhones || ""),
    };
    if ("error" in parsed) return await show(req, res, 400, { error: parsed.error, values });
    if (parsed.value.enabled && !req.user.emailVerifiedAt)
      return await show(req, res, 400, {
        error: "Verify your email address before you switch the public page on.",
        values,
      });
    const page = await svc.getOrCreate(req.user._id);
    await CheckPage.updateOne({ _id: page._id }, { ...parsed.value, saved: true });
    return res.redirect("/settings/check?saved=1");
  } catch (err) {
    return next(err);
  }
});

router.post("/new-link", perUser("check-link", 10), async (req, res, next) => {
  try {
    await svc.rotateSlug(req.user._id);
    res.redirect("/settings/check?link=1");
  } catch (err) {
    next(err);
  }
});

module.exports = router;
