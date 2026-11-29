// Settings → People: the executive name watch (spec 2026-11-29-exec-name-watch).
// Names travel only in POST bodies and rendered pages; URLs carry ids.
const { Router } = require("express");
const { requireAuth } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const people = require("../services/people");
const { isCommon } = require("../services/people/names");

const router = Router();
router.use(requireAuth);

const perUser = (action, max) =>
  rateLimit({ max, windowMs: 60 * 60 * 1000, key: (req) => `user:${req.user._id}:${action}` });

const SOURCE_LABELS = {
  registration: "New domain registrations",
  lookalike: "Your lookalike watch",
  certificate: "Certificate names",
  leak: "Leak mentions",
};

const NOTICES = {
  added: "Person added. The first search runs within five minutes.",
  removed: "Person removed. Their name, consent record and matches are deleted.",
};

async function render(req, res, status, extra = {}) {
  const list = (await people.listPeople(req.user)).map((row) => ({
    ...row,
    common: row.person.common || isCommon(row.person),
  }));
  res.status(status).render("settings/people", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "people",
    error: null,
    notice: NOTICES[Object.keys(NOTICES).find((k) => req.query[k])] || null,
    people: list,
    max: people.MAX_PEOPLE,
    sources: people.PERSON_SOURCES,
    sourceLabels: SOURCE_LABELS,
    retentionDays: people.RETENTION_DAYS,
    noticeVersion: people.NOTICE_VERSION,
    org: req.user.company || "",
    values: {},
    today: new Date().toISOString().slice(0, 10),
    ...extra,
  });
}

router.get("/", (req, res, next) => render(req, res, 200).catch(next));

router.get("/notice", (req, res) =>
  res.render("settings/people-notice", {
    title: "Privacy notice",
    active: "settings",
    crumbs: ["Account", "Settings", "People"],
    retentionDays: people.RETENTION_DAYS,
    noticeVersion: people.NOTICE_VERSION,
    org: req.user.company || "",
  })
);

router.post("/", perUser("people-add", 30), async (req, res, next) => {
  try {
    const r = await people.addPerson(req.user, req.body);
    if (r.error) {
      const scope = [req.body.scope || []].flat();
      return await render(req, res, 400, { error: r.error, values: { ...req.body, scope } });
    }
    return res.redirect("/settings/people?added=1");
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/delete", async (req, res, next) => {
  try {
    if (!(await people.removePerson(req.user, req.params.id))) return next();
    return res.redirect("/settings/people?removed=1");
  } catch (err) {
    return next(err);
  }
});

router.post("/matches/:id/dismiss", async (req, res, next) => {
  try {
    if (!(await people.dismissMatch(req.user, req.params.id))) return next();
    return res.redirect("/settings/people");
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
