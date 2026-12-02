const { Router } = require("express");
const { z } = require("zod");
const { requireAuth } = require("../middleware/session");
const { domainName } = require("../schemas/domain");
const { Domain } = require("../models");
const { loadDomain } = require("./domains");
const { MAX_RETIRED } = require("../services/watch/integrity");

/** Own-domain integrity settings: retired domains and the expiry warning window. */
const router = Router();

const NOTICES = {
  retired_invalid: "That is not a domain name.",
  retired_self: "That is the watched domain itself.",
  retired_exists: "That retired domain is already listed.",
  retired_limit: `Up to ${MAX_RETIRED} retired domains per watched domain.`,
  expiry_invalid: "The expiry warning is 1 to 365 days.",
};

const expiryDays = z.coerce.number().int().min(1).max(365);

// The domain page lives in routes/domains.js; this only hands it the notice to show.
router.get("/:id", (req, res, next) => {
  res.locals.integrityNotice = NOTICES[String(req.query.integrity || "")] || null;
  next();
});

function done(req, res, body) {
  if (req.accepts(["json", "html"]) === "html")
    return res.redirect(`/domains/${req.domain._id}#retired`);
  return res.json({ ok: true, ...body });
}

function refuse(req, res, status, code) {
  if (req.accepts(["json", "html"]) === "html")
    return res.redirect(`/domains/${req.domain._id}?integrity=${code}#retired`);
  return res.status(status).json({ error: code });
}

router.post("/:id/retired", requireAuth, loadDomain, async (req, res, next) => {
  try {
    const parsed = domainName.safeParse(req.body?.name);
    if (!parsed.success) return refuse(req, res, 400, "retired_invalid");
    const name = parsed.data;
    if (name === req.domain.name) return refuse(req, res, 400, "retired_self");
    const list = /** @type {{ name: string }[]} */ (req.domain.retiredDomains || []);
    if (list.some((r) => r.name === name)) return refuse(req, res, 409, "retired_exists");
    if (list.length >= MAX_RETIRED) return refuse(req, res, 422, "retired_limit");
    // The filter repeats both checks so two parallel adds cannot pass them together.
    const result = await Domain.updateOne(
      {
        _id: req.domain._id,
        "retiredDomains.name": { $ne: name },
        [`retiredDomains.${MAX_RETIRED - 1}`]: { $exists: false },
      },
      { $push: { retiredDomains: { name, addedAt: new Date(), state: "unknown" } } }
    );
    if (!result.modifiedCount) return refuse(req, res, 409, "retired_exists");
    return done(req, res, { name });
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/retired/delete", requireAuth, loadDomain, async (req, res, next) => {
  try {
    const name = String(req.body?.name || "")
      .trim()
      .toLowerCase();
    await Domain.updateOne({ _id: req.domain._id }, { $pull: { retiredDomains: { name } } });
    return done(req, res, {});
  } catch (err) {
    return next(err);
  }
});

router.post("/:id/integrity", requireAuth, loadDomain, async (req, res, next) => {
  try {
    const parsed = expiryDays.safeParse(req.body?.expiryDays);
    if (!parsed.success) return refuse(req, res, 400, "expiry_invalid");
    await Domain.updateOne({ _id: req.domain._id }, { $set: { integrityExpiryDays: parsed.data } });
    return done(req, res, { expiryDays: parsed.data });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
