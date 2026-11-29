const { Router } = require("express");
const { requireAuth, requireVerified } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { Sighting } = require("../models");
const suppliers = require("../services/suppliers");

// Mounted at the app root: owns /suppliers and /settings/finance.
const router = Router();

const NOTICES = {
  supplier_invalid:
    "Enter a domain such as northwind-paper.com, and a name of up to 80 characters.",
  supplier_limit: `You can watch up to ${suppliers.MAX_SUPPLIERS} supplier domains.`,
  supplier_exists: "That supplier domain is already watched.",
  supplier_is_own:
    "That domain is already one of your own domains. Remove it from Domains first to watch it as a supplier.",
};

/** JSON for API callers, a redirect with a notice for browser forms. */
function refuse(req, res, status, code) {
  if (req.accepts(["json", "html"]) === "html") return res.redirect(`/suppliers?error=${code}`);
  return res.status(status).json({ error: code });
}

router.get("/suppliers", requireAuth, async (req, res, next) => {
  try {
    const userId = req.user._id;
    const list = await suppliers.listSuppliers(userId);
    const counts = await Sighting.aggregate([
      { $match: { userId, state: "open", domainId: { $in: list.map((d) => d._id) } } },
      { $group: { _id: "$domainId", n: { $sum: 1 } } },
    ]);
    const open = new Map(counts.map((c) => [String(c._id), c.n]));
    res.render("suppliers", {
      title: "Suppliers",
      active: "suppliers",
      crumbs: ["Watch", "Suppliers"],
      suppliers: list.map((d) => ({ ...d, openSightings: open.get(String(d._id)) || 0 })),
      limit: suppliers.MAX_SUPPLIERS,
      contact: financeContactOf(req.user)?.email ? financeContactOf(req.user) : null,
      verified: Boolean(req.user.emailVerifiedAt),
      notice: NOTICES[String(req.query.error || "")] || null,
    });
  } catch (err) {
    next(err);
  }
});

const STATUS = { added: 302, supplier_limit: 422, supplier_exists: 409, supplier_is_own: 409 };

router.post("/suppliers", requireAuth, requireVerified, async (req, res, next) => {
  const parsed = suppliers.supplierBody.safeParse(req.body);
  if (!parsed.success) return refuse(req, res, 400, "supplier_invalid");
  try {
    const r = await suppliers.addSupplier(req.user._id, parsed.data);
    if (r !== "added") return refuse(req, res, STATUS[r], r);
    return res.redirect("/suppliers");
  } catch (err) {
    return next(err);
  }
});

const perUser = rateLimit({
  max: 10,
  windowMs: 60 * 60 * 1000,
  key: (req) => `user:${req.user._id}:finance`,
});

/** @returns {{ email?: string, name?: string, lastSentAt?: Date, lastError?: string } | undefined} */
const financeContactOf = (user) => /** @type {any} */ (user)?.financeContact;

function financePage(req, res, status, extra = {}) {
  res.status(status).render("settings/finance", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "finance",
    error: null,
    notice: null,
    values: financeContactOf(req.user) || {},
    contact: financeContactOf(req.user) || null,
    ...extra,
  });
}

router.get("/settings/finance", requireAuth, (req, res) =>
  financePage(req, res, 200, { notice: req.query.saved ? "Finance contact saved." : null })
);

router.post("/settings/finance", requireAuth, perUser, async (req, res, next) => {
  const parsed = suppliers.financeBody.safeParse(req.body);
  if (!parsed.success)
    return financePage(req, res, 400, {
      values: req.body || {},
      error: "Enter a valid email address, or leave it empty to stop supplier alerts.",
    });
  try {
    await suppliers.setFinanceContact(req.user, parsed.data);
    return res.redirect("/settings/finance?saved=1");
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
