const { Router } = require("express");
const { isValidObjectId } = require("mongoose");
const { requireAuth } = require("../middleware/session");
const CodeWatch = require("../models/codeWatch");
const CodeSighting = require("../models/codeSighting");
const { parseLines } = require("../schemas/code-watch");
const { byWorst } = require("../lib/view-helpers");

const router = Router();
router.use(requireAuth);

const RUN_COOLDOWN_MS = 10 * 60 * 1000;
const PLATFORM_LABELS = {
  github: "GitHub",
  gitlab: "GitLab",
  npm: "npm",
  pypi: "PyPI",
  nuget: "NuGet",
};
const MATCH_LABELS = {
  exact: "same name as",
  typo: "typo of",
  contains: "contains",
  own_confusable: "confusable with your package",
  own_typo: "typo of your package",
  own_elsewhere: "same name as your package on another registry",
};
const NOTICES = {
  saved: "Code and package watch saved.",
  queued: "A run is queued; results appear here within a few minutes.",
};
const ERRORS = {
  off: "Turn the watch on first.",
  recent: "The last run was less than 10 minutes ago. Try again later.",
};

/** Only https links are shown as links; anything else is plain text. */
const safeUrl = (u) => (/^https:\/\//.test(String(u || "")) ? String(u) : null);

const asLines = (list, key) => (list || []).map((x) => `${x[key]}:${x.name}`).join("\n");

async function render(req, res, { status = 200, error = null, values = null } = {}) {
  const userId = req.user._id;
  const [watch, rows] = await Promise.all([
    CodeWatch.findOne({ userId }).lean(),
    CodeSighting.find({ userId, state: { $in: ["open", "dismissed"] } })
      .sort({ lastSeenAt: -1 })
      .limit(500)
      .lean(),
  ]);
  const view = rows.map((s) => ({
    ...s,
    link: safeUrl(s.url),
    platformLabel: PLATFORM_LABELS[s.platform] || s.platform,
    matchLabel: MATCH_LABELS[s.match?.kind] || s.match?.kind || "",
    matchWith: s.match?.ownPackage || s.match?.term || "",
  }));
  res.status(status).render("code-watch", {
    title: "Code and packages",
    active: "codewatch",
    crumbs: ["Watch", "Code and packages"],
    watch,
    values: values || {
      enabled: Boolean(watch?.enabled),
      ownPackages: asLines(watch?.ownPackages, "ecosystem"),
      ownAccounts: asLines(watch?.ownAccounts, "platform"),
    },
    open: view.filter((s) => s.state === "open").sort(byWorst),
    dismissed: view.filter((s) => s.state === "dismissed"),
    notice: NOTICES[Object.keys(NOTICES).find((k) => req.query[k])] || null,
    error: error || ERRORS[String(req.query.error || "")] || null,
    platformLabels: PLATFORM_LABELS,
  });
}

router.get("/", async (req, res, next) => {
  try {
    await render(req, res);
  } catch (err) {
    next(err);
  }
});

router.post("/settings", async (req, res, next) => {
  try {
    const enabled = req.body.enabled === "on";
    const packages = parseLines(req.body.ownPackages, CodeWatch.ECOSYSTEMS);
    const accounts = parseLines(req.body.ownAccounts, CodeWatch.PLATFORMS);
    const errors = [
      ...packages.errors.map((e) => `Your packages, ${e[0].toLowerCase()}${e.slice(1)}`),
      ...accounts.errors.map((e) => `Your accounts, ${e[0].toLowerCase()}${e.slice(1)}`),
    ];
    if (errors.length) {
      return await render(req, res, {
        status: 400,
        error: errors.join(" "),
        values: {
          enabled,
          ownPackages: String(req.body.ownPackages || ""),
          ownAccounts: String(req.body.ownAccounts || ""),
        },
      });
    }
    const userId = req.user._id;
    const prev = await CodeWatch.findOne({ userId }).lean();
    const set = {
      enabled,
      ownPackages: packages.items.map((p) => ({ ecosystem: p.platform, name: p.name })),
      ownAccounts: accounts.items.map((a) => ({
        platform: a.platform,
        name: a.name.toLowerCase(),
      })),
    };
    // Turning it on (or saving it on before any run) schedules the first run right away.
    if (enabled && (!prev?.enabled || !prev?.nextRunAt)) set.nextRunAt = new Date();
    await CodeWatch.updateOne({ userId }, { $set: set }, { upsert: true });
    res.redirect("/code-watch?saved=1");
  } catch (err) {
    next(err);
  }
});

router.post("/run", async (req, res, next) => {
  try {
    const watch = await CodeWatch.findOne({ userId: req.user._id }).lean();
    if (!watch?.enabled) return res.redirect("/code-watch?error=off");
    const recent =
      watch.runningSince ||
      (watch.lastRunAt && Date.now() - new Date(watch.lastRunAt).getTime() < RUN_COOLDOWN_MS);
    if (recent) return res.redirect("/code-watch?error=recent");
    await CodeWatch.updateOne({ _id: watch._id }, { $set: { nextRunAt: new Date() } });
    res.redirect("/code-watch?queued=1");
  } catch (err) {
    next(err);
  }
});

/** The account an "Ours" click marks as the customer's own. */
function accountOf(s) {
  if (s.assetType === "org" || s.assetType === "group") return s.name.toLowerCase();
  if (s.owner) return s.owner.toLowerCase();
  if (s.platform === "npm" && s.name.startsWith("@")) return s.name.slice(1).split("/")[0];
  return null;
}

const ACTIONS = {
  dismiss: (s) => ({ $set: { state: "dismissed", dismissedAtSeverity: s.severity } }),
  reopen: () => ({ $set: { state: "open" }, $unset: { dismissedAtSeverity: 1 } }),
  ours: () => ({ $set: { state: "ignored" } }),
};

router.post("/sightings/:id/:action", async (req, res, next) => {
  try {
    const act = Object.hasOwn(ACTIONS, req.params.action) ? ACTIONS[req.params.action] : null;
    if (!act || !isValidObjectId(req.params.id)) return next();
    const s = await CodeSighting.findOne({ _id: req.params.id, userId: req.user._id }).lean();
    if (!s) return next();
    await CodeSighting.updateOne({ _id: s._id }, act(s));
    const account = req.params.action === "ours" ? accountOf(s) : null;
    if (account) {
      await CodeWatch.updateOne(
        { userId: req.user._id },
        {
          $addToSet: { ownAccounts: { platform: s.platform, name: account } },
        },
        { upsert: true }
      );
    }
    res.redirect("/code-watch");
  } catch (err) {
    next(err);
  }
});

module.exports = router;
