const { Router } = require("express");
const { z } = require("zod");
const { requireAuth, requireVerified } = require("../middleware/session");
const { rateLimit } = require("../middleware/rate-limit");
const { loadDomain } = require("./domains");
const { Sighting } = require("../models");
const M365Connection = require("../models/m365Connection");
const { seal, open } = require("../lib/secret-box");
const runner = require("../services/reach/runner");
const { errorText } = require("../services/reach/messages");

/** Settings → Microsoft 365, and the "Check mail" action on a sighting. */
const router = Router();

const perUser = (action, max) =>
  rateLimit({ max, windowMs: 60 * 60 * 1000, key: (req) => `user:${req.user._id}:${action}` });

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const connectionBody = z.object({
  tenantId: z
    .string()
    .trim()
    .toLowerCase()
    .regex(GUID, "Enter the directory (tenant) ID, a GUID from the app's Overview page."),
  clientId: z
    .string()
    .trim()
    .toLowerCase()
    .regex(GUID, "Enter the application (client) ID, a GUID from the app's Overview page."),
  clientSecret: z
    .string()
    .trim()
    .refine(
      (v) => v === "" || /^[\x21-\x7e]{8,256}$/.test(v),
      "That does not look like a client secret value."
    )
    .default(""),
  clicks: z.string().optional(),
});

function page(req, res, status, conn, extra = {}) {
  res.status(status).render("settings/microsoft", {
    title: "Settings",
    active: "settings",
    crumbs: ["Account", "Settings"],
    section: "microsoft",
    conn,
    values: conn || {},
    errorText,
    error: null,
    notice: null,
    ...extra,
  });
}

router.get("/settings/microsoft", requireAuth, async (req, res, next) => {
  try {
    const conn = await M365Connection.findOne({ userId: req.user._id }).lean();
    const notice = req.query.saved
      ? "Connection saved. Test it before the first check."
      : req.query.tested
        ? "Connection works."
        : req.query.removed
          ? "Microsoft 365 disconnected."
          : null;
    page(req, res, 200, conn, { notice });
  } catch (err) {
    next(err);
  }
});

router.post(
  "/settings/microsoft",
  requireAuth,
  requireVerified,
  perUser("m365-save", 20),
  async (req, res, next) => {
    try {
      const existing = await M365Connection.findOne({ userId: req.user._id }).lean();
      const parsed = connectionBody.safeParse(req.body);
      const fail = (msg) => page(req, res, 400, existing, { values: req.body, error: msg });
      if (!parsed.success) return fail(parsed.error.issues[0].message);
      const { tenantId, clientId, clientSecret, clicks } = parsed.data;
      if (!clientSecret && !existing) return fail("Enter the client secret value.");
      const set = { tenantId, clientId, clicks: clicks === "on" };
      if (clientSecret)
        Object.assign(set, {
          secretBox: seal(clientSecret, runner.SECRET_PURPOSE),
          secretHint: clientSecret.slice(-4),
        });
      const changed =
        Boolean(clientSecret) ||
        !existing ||
        existing.tenantId !== tenantId ||
        existing.clientId !== clientId;
      await M365Connection.updateOne(
        { userId: req.user._id },
        {
          $set: set,
          ...(changed ? { $unset: { verifiedAt: 1, lastError: 1, lastErrorAt: 1 } } : {}),
        },
        { upsert: true }
      );
      return res.redirect("/settings/microsoft?saved=1");
    } catch (err) {
      return next(err);
    }
  }
);

router.post(
  "/settings/microsoft/test",
  requireAuth,
  perUser("m365-test", 20),
  async (req, res, next) => {
    try {
      const conn = await M365Connection.findOne({ userId: req.user._id });
      if (!conn) return res.redirect("/settings/microsoft");
      const failWith = async (code) => {
        await M365Connection.updateOne(
          { _id: conn._id },
          { $set: { lastError: code, lastErrorAt: new Date() }, $unset: { verifiedAt: 1 } }
        );
        return res.redirect("/settings/microsoft");
      };
      let clientSecret;
      try {
        clientSecret = open(conn.secretBox, runner.SECRET_PURPOSE);
      } catch {
        return failWith("secret_unreadable");
      }
      let result;
      try {
        result = await runner
          .sourceFor({
            tenantId: conn.tenantId,
            clientId: conn.clientId,
            clientSecret,
            clicks: Boolean(conn.clicks),
          })
          .test();
      } catch (err) {
        return failWith(runner.codeOf(err));
      }
      // Mail works; a click problem is kept as the visible warning.
      const clicksProblem = result.clicks && result.clicks !== "ok" ? result.clicks : null;
      await M365Connection.updateOne(
        { _id: conn._id },
        clicksProblem
          ? { $set: { verifiedAt: new Date(), lastError: clicksProblem, lastErrorAt: new Date() } }
          : { $set: { verifiedAt: new Date() }, $unset: { lastError: 1, lastErrorAt: 1 } }
      );
      return res.redirect("/settings/microsoft?tested=1");
    } catch (err) {
      return next(err);
    }
  }
);

router.post("/settings/microsoft/delete", requireAuth, async (req, res, next) => {
  try {
    await M365Connection.deleteOne({ userId: req.user._id });
    return res.redirect("/settings/microsoft?removed=1");
  } catch (err) {
    return next(err);
  }
});

router.post(
  "/domains/:id/sightings/:sid/reach",
  requireAuth,
  loadDomain,
  perUser("reach-check", 60),
  async (req, res, next) => {
    try {
      const sighting = await Sighting.findOne({ _id: req.params.sid, domainId: req.domain._id });
      if (!sighting) return res.status(404).json({ error: "not_found" });
      const check = await runner.requestCheck({ userId: req.user._id, sighting });
      runner.kick(req.user._id);
      if (req.accepts(["json", "html"]) === "html")
        return res.redirect(`/domains/${req.domain._id}`);
      return res.status(202).json({ ok: true, status: check.status });
    } catch (err) {
      return next(err);
    }
  }
);

module.exports = router;
