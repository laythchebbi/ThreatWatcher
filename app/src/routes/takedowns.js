const { Router } = require("express");
const { z } = require("zod");
const { requireAuth, requireVerified } = require("../middleware/session");
const { Domain, Sighting } = require("../models");
const TakedownCase = require("../models/takedownCase");
const TakedownSettings = require("../models/takedownSettings");
const cases = require("../services/takedown/cases");
const channels = require("../services/takedown/channels");

const router = Router();
router.use(requireAuth);

const NOTICES = {
  case_exists: "This lookalike already has an open case.",
  no_channels: "Pick at least one contact.",
  already_prepared: "That contact already has a report in flight.",
  not_draft: "That report was already handled.",
  not_sent: "Mark a report as sent before recording the answer.",
  bad_status: "That status does not apply to this report.",
  registrar_not_reported:
    "ICANN only takes a complaint after the registrar had the report. Send the NetBeacon report first.",
  submit_failed:
    "The channel refused the submission. Nothing was sent; the error is on the report.",
  confirm_required: "Tick the box to confirm you checked the report before it goes out.",
  not_open: "Only an open case can be marked removed.",
  already_closed: "The case is already closed.",
  unknown_channel: "Unknown channel.",
  cctld:
    "ICANN does not handle country-code domains. Report it to the ccTLD registry instead (for .ca, CIRA).",
  too_soon:
    "ICANN asks you to give the registrar reasonable time. File the complaint no earlier than a day after the registrar report.",
  no_status: "That channel has no status to check.",
  status_failed: "The status check failed. Try again later.",
  settings_saved: "Takedown settings saved.",
  settings_invalid: "Check the fields: email must be an address, hours between 1 and 720.",
};

/** JSON for API callers, a redirect with a notice for browser forms. */
function done(req, res, path, code, status = 200) {
  if (req.accepts(["json", "html"]) === "html")
    return res.redirect(code ? `${path}?n=${code}` : path);
  return res.status(status).json(code && status >= 400 ? { error: code } : { ok: true, code });
}

/** Coded service errors become a notice; anything else is a real error. */
function handle(req, res, next, path) {
  return (err) => {
    if (err && err.code && NOTICES[err.code]) return done(req, res, path, err.code, 409);
    return next(err);
  };
}

const ctxOf = async (req) => ({
  user: req.user,
  settings: await TakedownSettings.findOne({ userId: req.user._id }).lean(),
});

router.get("/", async (req, res, next) => {
  try {
    const list = await TakedownCase.find({ userId: req.user._id }).sort({ updatedAt: -1 }).lean();
    const order = { open: 0, removed: 1, closed: 2 };
    list.sort((a, b) => order[a.state] - order[b.state]);
    res.render("takedowns/index", {
      title: "Takedowns",
      active: "takedowns",
      crumbs: ["Watch", "Takedowns"],
      list,
      metrics: cases.metrics(list),
      ttd: cases.timeToTakedownHours,
      channelLabel: (id) => channels.get(id)?.label || id,
      notice: NOTICES[String(req.query.n || "")] || null,
    });
  } catch (err) {
    next(err);
  }
});

async function loadSighting(req) {
  const sighting = await Sighting.findOne({
    _id: String(req.query.sighting || req.body?.sightingId || ""),
    userId: req.user._id,
  }).lean();
  if (!sighting) return null;
  const domain = await Domain.findOne({ _id: sighting.domainId, userId: req.user._id }).lean();
  return domain ? { sighting, domain } : null;
}

router.get("/new", async (req, res, next) => {
  try {
    const found = await loadSighting(req);
    if (!found) return res.status(404).json({ error: "not_found" });
    const ctx = await ctxOf(req);
    const ladder = cases.defaultLadder(found.sighting);
    return res.render("takedowns/new", {
      title: "New takedown case",
      active: "takedowns",
      crumbs: ["Watch", "Takedowns", "New case"],
      ...found,
      choices: channels.ladderChoices(ladder).map((ch) => ({
        id: ch.id,
        label: ch.label,
        blurb: ch.blurb,
        api: ch.canSubmit(ctx.settings),
        checked: ladder.includes(ch.id),
      })),
      followUpHours: ctx.settings?.followUpHours || 48,
    });
  } catch (err) {
    return next(err);
  }
});

const openBody = z.object({
  sightingId: z.string().min(1),
  ladder: z.union([z.string(), z.array(z.string())]).optional(),
  followUpHours: z.coerce.number().int().min(1).max(720).optional(),
});

router.post("/", requireVerified, async (req, res, next) => {
  try {
    const parsed = openBody.safeParse(req.body);
    if (!parsed.success) return done(req, res, "/takedowns", "no_channels", 400);
    const found = await loadSighting(req);
    if (!found) return res.status(404).json({ error: "not_found" });
    const raw = parsed.data.ladder;
    const picked = (Array.isArray(raw) ? raw : raw ? [raw] : []).filter((id) => channels.get(id));
    if (!picked.length)
      return done(req, res, `/takedowns/new?sighting=${found.sighting._id}`, "no_channels", 400);
    // Keep the recommended order whatever order the form sent.
    const order = channels.ladderChoices(cases.defaultLadder(found.sighting)).map((c) => c.id);
    const ladder = order.filter((id) => picked.includes(id));
    const c = await cases.openCase({
      user: req.user,
      ...found,
      ctx: await ctxOf(req),
      ladder,
      followUpHours: parsed.data.followUpHours,
    });
    if (req.accepts(["json", "html"]) === "html") return res.redirect(`/takedowns/${c._id}`);
    return res.status(201).json({ ok: true, id: String(c._id) });
  } catch (err) {
    return handle(req, res, next, "/takedowns")(err);
  }
});

const settingsBody = z.object({
  reporterName: z.string().trim().max(80).optional(),
  reporterEmail: z.union([z.literal(""), z.email().max(254)]).optional(),
  followUpHours: z.coerce.number().int().min(1).max(720),
  cloudflareAccountId: z
    .union([
      z.literal(""),
      z
        .string()
        .trim()
        .regex(/^[a-f0-9]{32}$/),
    ])
    .optional(),
  cloudflareApiToken: z.string().trim().max(200).optional(),
});

router.get("/settings", async (req, res, next) => {
  try {
    const s = await TakedownSettings.findOne({ userId: req.user._id }).lean();
    res.render("takedowns/settings", {
      title: "Takedown settings",
      active: "takedowns",
      crumbs: ["Watch", "Takedowns", "Settings"],
      s: s || {},
      notice: NOTICES[String(req.query.n || "")] || null,
    });
  } catch (err) {
    next(err);
  }
});

/** Keys are write-only: an empty field keeps the stored one, "-" clears it. */
function keyUpdate(set, unset, path, value) {
  if (value === "-") unset[path] = 1;
  else if (value) set[path] = value;
}

router.post("/settings", async (req, res, next) => {
  try {
    const parsed = settingsBody.safeParse(req.body);
    if (!parsed.success) return done(req, res, "/takedowns/settings", "settings_invalid", 400);
    const v = parsed.data;
    const set = {
      reporterName: v.reporterName || "",
      reporterEmail: v.reporterEmail || "",
      followUpHours: v.followUpHours,
    };
    const unset = {};
    keyUpdate(set, unset, "cloudflare.apiToken", v.cloudflareApiToken);
    if (v.cloudflareAccountId) set["cloudflare.accountId"] = v.cloudflareAccountId;
    await TakedownSettings.updateOne(
      { userId: req.user._id },
      { $set: set, ...(Object.keys(unset).length ? { $unset: unset } : {}) },
      { upsert: true }
    );
    return done(req, res, "/takedowns/settings", "settings_saved");
  } catch (err) {
    return next(err);
  }
});

/** The case loadCase attached. */
const caseOf = (req) => /** @type {any} */ (req).takedown;

/** Resolve :id to the caller's case or 404. */
async function loadCase(req, res, next) {
  try {
    const c = await TakedownCase.findOne({ _id: req.params.id, userId: req.user._id });
    if (!c) return res.status(404).json({ error: "not_found" });
    /** @type {any} */ (req).takedown = c;
    return next();
  } catch (err) {
    return next(err);
  }
}

router.get("/:id", loadCase, async (req, res, next) => {
  try {
    const c = caseOf(req);
    const ctx = await ctxOf(req);
    const sighting = await Sighting.findById(c.sightingId).lean();
    const sent = c.reports.filter((r) => r.sentAt);
    res.render("takedowns/case", {
      title: c.lookalike,
      active: "takedowns",
      crumbs: ["Watch", "Takedowns", c.lookalike],
      c,
      sighting,
      siteLooksDown:
        c.state === "open" && Boolean(sighting) && (sighting.inactive || !sighting.dns?.resolves),
      ttd: cases.timeToTakedownHours(c),
      channelOf: (id) => channels.get(id),
      apiReady: (id) => Boolean(channels.get(id)?.canSubmit(ctx.settings)),
      canEscalate:
        c.state === "open" &&
        sent.some((r) => r.channel === "netbeacon") &&
        !c.reports.some((r) => r.channel === "icann" && r.status !== "discarded"),
      spare: channels
        .all()
        .filter((ch) => ch.id !== "icann")
        .filter(
          (ch) =>
            !c.reports.some(
              (r) =>
                r.channel === ch.id &&
                !r.resolvedAt &&
                ["draft", "sent", "acknowledged"].includes(r.status)
            )
        ),
      followUpDue: (r) => {
        const from = r.status === "acknowledged" ? r.acknowledgedAt : r.sentAt;
        return from && !r.followedUpAt
          ? new Date(new Date(from).getTime() + c.followUpHours * 3600_000)
          : null;
      },
      notice: NOTICES[String(req.query.n || "")] || null,
    });
  } catch (err) {
    next(err);
  }
});

const path = (req) => `/takedowns/${caseOf(req)._id}`;

router.post("/:id/reports/:rid/confirm", loadCase, async (req, res, next) => {
  try {
    if (req.body?.confirm !== "yes") return done(req, res, path(req), "confirm_required", 400);
    await cases.confirmReport(caseOf(req), req.params.rid, {
      ctx: await ctxOf(req),
      subject: typeof req.body.subject === "string" ? req.body.subject.slice(0, 300) : undefined,
      body: typeof req.body.body === "string" ? req.body.body.slice(0, 20_000) : undefined,
      manual: req.body.manual === "yes",
    });
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

router.post(
  "/:id/reports/:rid/:status(acknowledged|removed|refused|discarded)",
  loadCase,
  async (req, res, next) => {
    try {
      await cases.setReportStatus(caseOf(req), req.params.rid, req.params.status, {
        ctx: await ctxOf(req),
        note: typeof req.body?.note === "string" ? req.body.note.trim() : undefined,
      });
      return done(req, res, path(req));
    } catch (err) {
      return handle(req, res, next, path(req))(err);
    }
  }
);

router.post("/:id/reports/:rid/check", loadCase, async (req, res, next) => {
  try {
    await cases.refreshStatus(caseOf(req), req.params.rid, { ctx: await ctxOf(req) });
    return done(req, res, path(req));
  } catch (err) {
    if (!err.code) req.log?.warn({ err }, "takedown status check failed");
    return handle(
      req,
      res,
      next,
      path(req)
    )(err.code ? err : Object.assign(err, { code: "status_failed" }));
  }
});

router.post("/:id/prepare", loadCase, async (req, res, next) => {
  try {
    const id = String(req.body?.channel || "");
    if (id === "icann" || !channels.get(id))
      return done(req, res, path(req), "unknown_channel", 400);
    await cases.prepareReport(caseOf(req), id, { ctx: await ctxOf(req), reason: "manual" });
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

router.post("/:id/escalate", loadCase, async (req, res, next) => {
  try {
    await cases.escalate(caseOf(req), { ctx: await ctxOf(req) });
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

router.post("/:id/removed", loadCase, async (req, res, next) => {
  try {
    const sighting = await Sighting.findById(caseOf(req).sightingId).lean();
    await cases.markRemoved(caseOf(req), { sighting });
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

router.post("/:id/reopen", loadCase, async (req, res, next) => {
  try {
    if (caseOf(req).state === "open") return done(req, res, path(req), "case_exists", 409);
    const open = await TakedownCase.exists({
      sightingId: caseOf(req).sightingId,
      state: "open",
      _id: { $ne: caseOf(req)._id },
    });
    if (open) return done(req, res, path(req), "case_exists", 409);
    await cases.reopenCase(caseOf(req), {
      ctx: await ctxOf(req),
      note: "Reopened by hand: the site is back",
    });
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

router.post("/:id/close", loadCase, async (req, res, next) => {
  try {
    await cases.closeCase(caseOf(req), {});
    return done(req, res, path(req));
  } catch (err) {
    return handle(req, res, next, path(req))(err);
  }
});

module.exports = router;
