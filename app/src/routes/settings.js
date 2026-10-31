const { Router } = require("express");
const { z } = require("zod");
const { requireAuth, getSession } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const account = require("../services/account");

const router = Router();

const perUser = (action, max) =>
  rateLimit({ max, windowMs: 60 * 60 * 1000, key: (req) => `user:${req.user._id}:${action}` });

// The confirmation link may be opened in any browser, signed in or not.
router.get("/email/confirm/:token", async (req, res, next) => {
  try {
    const email = await account.confirmEmailChange(req.params.token);
    res.status(email ? 200 : 400).render("auth/notice", {
      layout: false,
      title: "Sign-in email",
      error: email ? null : "This link has expired or was already used.",
      message: email ? `Your sign-in email is now ${email}. Sign in again with it.` : null,
    });
  } catch (err) {
    next(err);
  }
});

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

const emailBody = z.object({
  newEmail: z.string().trim().toLowerCase().email("Enter a valid email address.").max(254),
  password: z.string().min(1).max(128),
});
const passwordBody = z.object({
  current: z.string().min(1).max(128),
  next: z.string().min(10, "Use 10 to 128 characters.").max(128, "Use 10 to 128 characters."),
});

function signInPage(req, res, status, extra) {
  res.status(status).render("settings/sign-in", {
    ...view(req, "sign-in"),
    pendingEmail: req.user.pendingEmail || null,
    ...extra,
  });
}

router.get("/sign-in", (req, res) =>
  signInPage(req, res, 200, {
    notice: req.query.sent
      ? "Check your new address for a confirmation link. Your sign-in email changes once you open it."
      : req.query.password
        ? "Password changed. Every other device was signed out."
        : null,
  })
);

router.post("/sign-in/email", perUser("email", 5), async (req, res, next) => {
  const parsed = emailBody.safeParse(req.body);
  if (!parsed.success) return signInPage(req, res, 400, { error: parsed.error.issues[0].message });
  try {
    const r = await account.startEmailChange(req.user, parsed.data);
    if (r === "bad_password")
      return signInPage(req, res, 400, { error: "Your current password is wrong." });
    return res.redirect("/settings/sign-in?sent=1");
  } catch (err) {
    return next(err);
  }
});

router.post("/sign-in/password", perUser("password", 10), async (req, res, next) => {
  const parsed = passwordBody.safeParse(req.body);
  if (!parsed.success) return signInPage(req, res, 400, { error: parsed.error.issues[0].message });
  try {
    const r = await account.changePassword(req.user, parsed.data);
    if (r.result === "bad_password")
      return signInPage(req, res, 400, { error: "Your current password is wrong." });
    const session = await getSession(req, res);
    session.sv = r.sessionVersion;
    session.issuedAt = Date.now();
    await session.save();
    return res.redirect("/settings/sign-in?password=1");
  } catch (err) {
    return next(err);
  }
});

const deleteBody = z.object({
  typedEmail: z.string().max(254),
  password: z.string().max(128),
});

router.get("/account", (req, res) => res.render("settings/account", view(req, "account")));

router.post("/account/delete", perUser("delete", 5), async (req, res, next) => {
  const parsed = deleteBody.safeParse(req.body);
  const r = parsed.success
    ? await account.deleteAccount(req.user, parsed.data).catch(next)
    : "mismatch";
  if (r === undefined) return undefined; // next(err) already called
  if (r !== "deleted") {
    return res.status(400).render("settings/account", {
      ...view(req, "account"),
      error:
        r === "bad_password"
          ? "Your password is wrong."
          : "Type your sign-in email exactly to confirm.",
    });
  }
  const session = await getSession(req, res);
  session.destroy();
  return res.redirect("/login?deleted=1");
});

module.exports = router;
