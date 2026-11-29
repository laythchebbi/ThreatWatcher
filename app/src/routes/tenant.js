// Microsoft 365 tenant connector pages (spec 2026-11-29-m365-tenant-connector).
const { Router } = require("express");
const { env } = require("../config");
const logger = require("../logger");
const { requireAuth, requireVerified, getSession } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const TenantLink = require("../models/tenantLink");
const TenantFinding = require("../models/tenantFinding");
const tenant = require("../services/tenant");
const consent = require("../services/tenant/consent");
const { runTenantChecks } = require("../services/tenant/run");
const { SEVERITY_ORDER } = require("../services/tenant/checks");

const router = Router();
router.use(requireAuth);

const perUser = (action, max) =>
  rateLimit({
    max,
    windowMs: 60 * 60 * 1000,
    key: (req) => `user:${req.user._id}:tenant:${action}`,
  });

const NOTICES = {
  connected: "Tenant connected. The first check runs within a minute.",
  checked: "Check finished.",
  disconnected:
    "Disconnected. The access token and every finding are deleted. To revoke the consent too, delete Threat Watcher under Enterprise applications in the Microsoft Entra admin center.",
};

const bySeverity = (a, b) =>
  SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity) ||
  new Date(b.firstSeenAt).getTime() - new Date(a.firstSeenAt).getTime();

async function render(req, res, status, extra = {}) {
  const userId = req.user._id;
  const link = await TenantLink.findOne({ userId }).lean();
  const open = link
    ? (await TenantFinding.find({ userId, resolvedAt: null }).lean()).sort(bySeverity)
    : [];
  const resolved = link
    ? await TenantFinding.find({ userId, resolvedAt: { $ne: null } })
        .sort({ resolvedAt: -1 })
        .limit(10)
        .lean()
    : [];
  const notice = Object.keys(NOTICES).find((k) => req.query[k]);
  res.status(status).render("tenant", {
    title: "Microsoft 365 tenant",
    active: "tenant",
    crumbs: ["Watch", "Microsoft 365 tenant"],
    configured: tenant.isConfigured(),
    permissions: tenant.PERMISSIONS,
    link,
    grants: open.filter((f) => f.kind === "risky_grant"),
    signIns: open.filter((f) => f.kind === "device_code_signin"),
    ca: open.filter((f) => f.kind === "ca_device_code"),
    resolved,
    notice: notice ? NOTICES[notice] : null,
    error: null,
    ...extra,
  });
}

const page = (fn) => (req, res, next) => Promise.resolve(fn(req, res)).catch(next);

router.get(
  "/",
  page((req, res) => render(req, res, 200))
);

// A link, not a form: Chrome applies CSP form-action to the redirect, and Microsoft's host
// is not 'self'. The state ties the callback to this session, so a forged visit gains nothing.
router.get(
  "/connect",
  requireVerified,
  perUser("connect", 10),
  page(async (req, res) => {
    const c = tenant.credentials();
    if (!c)
      return render(req, res, 400, {
        error: "The Microsoft 365 connector is not set up on this server.",
      });
    const state = consent.newState();
    const session = await getSession(req, res);
    session.m365State = state;
    await session.save();
    return res.redirect(
      consent.consentUrl({
        clientId: c.clientId,
        redirectUri: `${env.BASE_URL.replace(/\/$/, "")}/tenant/callback`,
        state: state.v,
      })
    );
  })
);

router.get(
  "/callback",
  page(async (req, res) => {
    const session = await getSession(req, res);
    const stored = session.m365State;
    delete session.m365State;
    await session.save();
    if (!consent.stateMatches(stored, req.query.state)) {
      return render(req, res, 400, {
        error: "This consent link has expired or was already used. Start again.",
      });
    }
    const r = consent.parseCallback(/** @type {Record<string, any>} */ (req.query));
    if ("reason" in r) {
      return render(req, res, 400, {
        error: `Microsoft did not grant consent: ${r.message || r.reason}`,
      });
    }
    const userId = req.user._id;
    const taken = await TenantLink.findOne({
      tenantId: r.tenantId,
      userId: { $ne: userId },
    }).lean();
    if (taken) {
      return render(req, res, 400, {
        error: "This tenant is already connected to another Threat Watcher account.",
      });
    }
    const mine = await TenantLink.findOne({ userId });
    if (mine && mine.tenantId !== r.tenantId) {
      await TenantFinding.deleteMany({ userId });
      await TenantLink.deleteOne({ _id: mine._id });
    }
    const link = await TenantLink.findOneAndUpdate(
      { userId },
      {
        $set: { tenantId: r.tenantId, status: "connected", nextCheckAt: new Date(), lastError: "" },
        $setOnInsert: { connectedAt: new Date() },
      },
      { upsert: true, new: true }
    );
    try {
      await tenant.graphFor(link).token();
    } catch (err) {
      await TenantLink.updateOne(
        { _id: link._id },
        { $set: { status: "consent_missing", lastError: String(err.message).slice(0, 300) } }
      );
    }
    logger.info({ tenantLink: String(link._id) }, "tenant connected");
    return res.redirect("/tenant?connected=1");
  })
);

router.post(
  "/check",
  perUser("check", 6),
  page(async (req, res) => {
    const link = await TenantLink.findOne({ userId: req.user._id });
    if (!link) return render(req, res, 404, { error: "No tenant is connected." });
    await runTenantChecks(link, { graph: tenant.graphFor(link) });
    return res.redirect("/tenant?checked=1");
  })
);

router.post(
  "/disconnect",
  page(async (req, res) => {
    const userId = req.user._id;
    await TenantLink.deleteOne({ userId });
    await TenantFinding.deleteMany({ userId });
    return res.redirect("/tenant?disconnected=1");
  })
);

module.exports = router;
