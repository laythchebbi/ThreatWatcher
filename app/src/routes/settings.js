const { Router } = require("express");
const { z } = require("zod");
const { requireAuth } = require("../middleware/session");
const account = require("../services/account");

const router = Router();
router.use(requireAuth);

const field = z.string().trim().max(80, "Keep each field to 80 characters.").optional();
const profileBody = z.object({
  name: field,
  company: field,
  jobTitle: field,
  timezone: z
    .string()
    .refine((v) => account.TIMEZONE_SET.has(v), "Choose a time zone from the list."),
});

/** Shared locals for every settings page. */
function view(req, section, extra = {}) {
  return {
    title: "Settings",
    active: section === "connectors" ? "connectors" : "settings",
    crumbs: ["Account", "Settings"],
    section,
    error: null,
    notice: null,
    ...extra,
  };
}

router.get("/", (_req, res) => res.redirect("/settings/profile"));

router.get("/profile", (req, res) => {
  res.render("settings/profile", {
    ...view(req, "profile"),
    timezones: account.TIMEZONES,
    offset: account.utcOffset(req.user.timezone || "UTC"),
    values: req.user,
    notice: req.query.saved ? "Profile saved." : null,
  });
});

router.post("/profile", async (req, res, next) => {
  const parsed = profileBody.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).render("settings/profile", {
      ...view(req, "profile"),
      timezones: account.TIMEZONES,
      offset: account.utcOffset(req.user.timezone || "UTC"),
      values: req.body,
      error: parsed.error.issues[0].message,
    });
  }
  try {
    await account.updateProfile(req.user, parsed.data);
    return res.redirect("/settings/profile?saved=1");
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
