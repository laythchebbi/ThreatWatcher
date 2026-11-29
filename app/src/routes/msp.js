// MSP console (spec docs/superpowers/specs/2026-11-29-msp-console-design.md).
// Every handler works on req.actor (the signed-in person), never on req.user, which is the
// client workspace while the person is inside one.
const { Router } = require("express");
const { z } = require("zod");
const { env } = require("../config");
const { requireAuth } = require("../middleware/session");
const { leaveClient } = require("../middleware/msp");
const { rateLimit } = require("../middleware/rate-limit");
const { User, Domain, Sighting } = require("../models");
const { Organization, Membership, MspInvite, ROLES } = require("../models/msp");
const msp = require("../services/msp");
const { billingRows, billingCsv, monthRange } = require("../services/msp-billing");
const { brandingBody } = require("../lib/brand");

const router = Router();

const ERRORS = {
  owner_delete:
    "You are the only owner of this MSP and it still has clients. Make another member an owner or remove the clients before deleting your account.",
  name_mismatch: "Type the client's name exactly to confirm.",
  already_member: "That account already belongs to an MSP.",
  email_unverified: "Verify your email first.",
  invite_invalid: "This invite link has expired or was already used.",
  last_owner: "An MSP keeps at least one owner.",
  forbidden: "Your role does not allow that.",
  client_unknown: "One of those clients does not belong to this MSP.",
  role_invalid: "Pick a role from the list.",
  validation: "Check the form and try again.",
  not_found: "Not found.",
};
const NOTICES = {
  created: "MSP account created. Add your first client below.",
  client_added: "Client added.",
  client_removed: "Client removed with all its data.",
  joined: "You joined the MSP.",
  branding_saved: "Branding saved.",
};

const name80 = (msg) => z.string().trim().min(1, msg).max(80, "Keep it to 80 characters.");
const orgBody = z.object({ name: name80("Name the MSP.") });
const clientBody = z.object({
  clientName: name80("Name the client."),
  clientRef: z.string().trim().max(80, "Keep it to 80 characters.").optional(),
});
const idList = z.preprocess(
  (v) => (v === undefined || v === "" ? [] : Array.isArray(v) ? v : String(v).split(",")),
  z
    .array(
      z
        .string()
        .trim()
        .regex(/^[a-f0-9]{24}$/i)
    )
    .max(500)
);
const inviteBody = z.object({ role: z.enum(ROLES), clientIds: idList });
const roleBody = z.object({ role: z.enum(ROLES), clientIds: idList.optional() });
const objectId = /^[a-f0-9]{24}$/i;

const writes = rateLimit({
  max: 60,
  windowMs: 60 * 60 * 1000,
  key: (req) => `msp:${req.actor && req.actor._id}`,
});

router.use(requireAuth);
router.use((req, res, next) => {
  // A workspace can never be the actor; guard anyway.
  if (!req.actor || req.actor.kind === "workspace") return res.status(403).end();
  return next();
});

// The console is home: opening any console page leaves the client the person was inside.
router.use(async (req, res, next) => {
  if (req.method !== "GET" || !req.msp || !req.msp.client) return next();
  try {
    await leaveClient(req);
    req.msp.client = null;
    req.user = req.actor;
    res.locals.user = req.actor;
    res.locals.msp = { ...res.locals.msp, client: null };
    return next();
  } catch (err) {
    return next(err);
  }
});

/** The person's membership and org, or a 403/redirect. */
function member(action) {
  return (req, res, next) => {
    const m = req.msp;
    if (!m) {
      if (req.method === "GET" && req.accepts(["json", "html"]) === "html")
        return res.redirect("/msp");
      return res.status(403).json({ error: "forbidden" });
    }
    if (!msp.can(m.membership.role, action)) return forbidden(req, res);
    return next();
  };
}

function forbidden(req, res) {
  if (req.accepts(["json", "html"]) === "html") {
    return res
      .status(403)
      .render("error", { title: "Not allowed", status: 403, message: ERRORS.forbidden });
  }
  return res.status(403).json({ error: "forbidden" });
}

function back(res, path, code) {
  return res.redirect(`${path}${path.includes("?") ? "&" : "?"}error=${encodeURIComponent(code)}`);
}

function view(req, extra) {
  return {
    title: "MSP console",
    active: "msp",
    crumbs: ["Account", "MSP console"],
    error: ERRORS[String(req.query.error || "")] || null,
    notice: NOTICES[String(req.query.notice || "")] || null,
    can: (action) => Boolean(req.msp && msp.can(req.msp.membership.role, action)),
    ...extra,
  };
}

/** Per-client counts for the console table. */
async function clientStats(clients) {
  const ids = clients.map((c) => c._id);
  const [domains, open] = await Promise.all([
    Domain.aggregate([
      { $match: { userId: { $in: ids } } },
      { $group: { _id: "$userId", n: { $sum: 1 }, last: { $max: "$lastWatchedAt" } } },
    ]),
    Sighting.aggregate([
      { $match: { userId: { $in: ids }, state: "open" } },
      { $group: { _id: { u: "$userId", s: "$severity" }, n: { $sum: 1 } } },
    ]),
  ]);
  const d = new Map(domains.map((r) => [String(r._id), r]));
  return clients.map((c) => {
    const id = String(c._id);
    const sev = Object.fromEntries(
      open.filter((r) => String(r._id.u) === id).map((r) => [r._id.s, r.n])
    );
    return {
      id,
      name: c.clientName,
      ref: c.clientRef || "",
      domains: (d.get(id) || {}).n || 0,
      lastWatchedAt: (d.get(id) || {}).last || null,
      open: Object.values(sev).reduce((a, b) => a + b, 0),
      urgent: (sev.critical || 0) + (sev.high || 0),
    };
  });
}

router.get("/", async (req, res, next) => {
  try {
    await leaveClient(req);
    if (!req.msp) {
      return res.render("msp/start", view(req, { verified: Boolean(req.actor.emailVerifiedAt) }));
    }
    const { org, membership } = req.msp;
    const clients = await clientStats(await msp.clientsFor(membership));
    return res.render(
      "msp/console",
      view(req, {
        org,
        role: membership.role,
        clients,
        totals: {
          clients: clients.length,
          domains: clients.reduce((a, c) => a + c.domains, 0),
          urgent: clients.reduce((a, c) => a + c.urgent, 0),
        },
        month: new Date().toISOString().slice(0, 7),
      })
    );
  } catch (err) {
    return next(err);
  }
});

router.post("/", writes, async (req, res, next) => {
  const parsed = orgBody.safeParse(req.body);
  if (!parsed.success) return back(res, "/msp", "validation");
  try {
    await msp.createOrg(req.actor, parsed.data);
    return res.redirect("/msp?notice=created");
  } catch (err) {
    if (err.code && ERRORS[err.code]) return back(res, "/msp", err.code);
    return next(err);
  }
});

router.post("/clients", member("client.create"), writes, async (req, res, next) => {
  const parsed = clientBody.safeParse(req.body);
  if (!parsed.success) return back(res, "/msp", "validation");
  try {
    await msp.createClient(req.msp.org, parsed.data);
    return res.redirect("/msp?notice=client_added");
  } catch (err) {
    return next(err);
  }
});

/** The client, if this member may open it; 404 otherwise (never reveal another MSP's ids). */
async function loadClient(req, res, next) {
  try {
    if (!req.msp || !objectId.test(req.params.id))
      return res.status(404).json({ error: "not_found" });
    const ws = await User.findById(req.params.id);
    if (!msp.canOpen(req.msp.membership, ws)) return res.status(404).json({ error: "not_found" });
    res.locals.client = ws;
    return next();
  } catch (err) {
    return next(err);
  }
}

router.post("/clients/:id/open", loadClient, async (req, res, next) => {
  try {
    req.session.actingAs = String(res.locals.client._id);
    await req.session.save();
    return res.redirect("/");
  } catch (err) {
    return next(err);
  }
});

router.post("/clients/:id/delete", loadClient, member("client.remove"), async (req, res, next) => {
  try {
    const ws = res.locals.client;
    if (String(req.body.typedName || "").trim() !== ws.clientName) {
      return back(res, "/msp", "name_mismatch");
    }
    await msp.removeClient(req.msp.org, ws);
    return res.redirect("/msp?notice=client_removed");
  } catch (err) {
    return next(err);
  }
});

async function membersPage(req, res, extra = {}) {
  const { org, membership } = req.msp;
  const [members, invites, clients] = await Promise.all([
    Membership.find({ orgId: org._id }).sort({ createdAt: 1 }).lean(),
    MspInvite.find({
      orgId: org._id,
      acceptedAt: { $exists: false },
      expiresAt: { $gt: new Date() },
    })
      .sort({ createdAt: -1 })
      .lean(),
    msp.clientsFor({ orgId: org._id, role: "owner", allClients: true }),
  ]);
  const people = await User.find({ _id: { $in: members.map((x) => x.userId) } })
    .select("email name")
    .lean();
  const byId = new Map(people.map((p) => [String(p._id), p]));
  const names = new Map(clients.map((c) => [String(c._id), c.clientName]));
  const scope = (x) =>
    x.allClients === false ? x.clientIds.map((id) => names.get(String(id))).filter(Boolean) : null;
  return res.status(extra.status || 200).render(
    "msp/members",
    view(req, {
      crumbs: ["Account", "MSP console", "Members"],
      org,
      role: membership.role,
      me: String(membership._id),
      roles: membership.role === "owner" ? ROLES : ROLES.filter((r) => r !== "owner"),
      members: members.map((x) => ({
        id: String(x._id),
        role: x.role,
        email: (byId.get(String(x.userId)) || {}).email || "deleted account",
        scope: scope(x),
      })),
      invites: invites.map((x) => ({
        id: String(x._id),
        role: x.role,
        expiresAt: x.expiresAt,
        scope: scope(x),
      })),
      clients: clients.map((c) => ({ id: String(c._id), name: c.clientName })),
      newLink: null,
      ...extra,
    })
  );
}

router.get("/members", member("members.view"), async (req, res, next) => {
  try {
    return await membersPage(req, res);
  } catch (err) {
    return next(err);
  }
});

router.post("/invites", member("members.invite"), writes, async (req, res, next) => {
  const parsed = inviteBody.safeParse(req.body);
  if (!parsed.success) return back(res, "/msp/members", "validation");
  try {
    const { token } = await msp.createInvite(req.msp.membership, parsed.data);
    // Shown once on this response; only its hash is stored, and no email is sent.
    res.set("cache-control", "no-store");
    return await membersPage(req, res, { newLink: `${env.BASE_URL}/msp/join/${token}` });
  } catch (err) {
    if (err.code && ERRORS[err.code]) return back(res, "/msp/members", err.code);
    return next(err);
  }
});

router.post("/invites/:id/revoke", member("members.invite"), async (req, res, next) => {
  try {
    if (objectId.test(req.params.id)) await msp.revokeInvite(req.msp.membership, req.params.id);
    return res.redirect("/msp/members");
  } catch (err) {
    return next(err);
  }
});

router.post("/members/:id/role", member("members.manage"), async (req, res, next) => {
  const parsed = roleBody.safeParse(req.body);
  if (!parsed.success || !objectId.test(req.params.id))
    return back(res, "/msp/members", "validation");
  try {
    await msp.setRole(req.msp.membership, req.params.id, parsed.data.role, parsed.data.clientIds);
    return res.redirect("/msp/members");
  } catch (err) {
    if (err.code && ERRORS[err.code]) return back(res, "/msp/members", err.code);
    return next(err);
  }
});

router.post("/members/:id/remove", member("members.manage"), async (req, res, next) => {
  try {
    if (!objectId.test(req.params.id)) return back(res, "/msp/members", "not_found");
    await msp.removeMember(req.msp.membership, req.params.id);
    const self = String(req.params.id) === String(req.msp.membership._id);
    return res.redirect(self ? "/msp" : "/msp/members");
  } catch (err) {
    if (err.code && ERRORS[err.code]) return back(res, "/msp/members", err.code);
    return next(err);
  }
});

router.get("/join/:token", async (req, res, next) => {
  try {
    const invite = await msp.findInvite(req.params.token);
    const org = invite ? await Organization.findById(invite.orgId).lean() : null;
    return res.status(org ? 200 : 400).render(
      "msp/join",
      view(req, {
        crumbs: ["Account", "MSP console", "Join"],
        org,
        invite,
        token: req.params.token,
        error: org ? ERRORS[String(req.query.error || "")] || null : ERRORS.invite_invalid,
      })
    );
  } catch (err) {
    return next(err);
  }
});

router.post("/join/:token", writes, async (req, res, next) => {
  try {
    await msp.acceptInvite(req.params.token, req.actor);
    return res.redirect("/msp?notice=joined");
  } catch (err) {
    if (err.code && ERRORS[err.code]) {
      return back(res, `/msp/join/${encodeURIComponent(req.params.token)}`, err.code);
    }
    return next(err);
  }
});

function brandingPage(req, res, values, error, status = 200) {
  return res.status(status).render(
    "msp/branding",
    view(req, {
      crumbs: ["Account", "MSP console", "Branding"],
      org: req.msp.org,
      values,
      error: error || null,
    })
  );
}

router.get("/branding", member("branding.edit"), (req, res) =>
  brandingPage(req, res, req.msp.org.branding || {})
);

router.post("/branding", member("branding.edit"), writes, async (req, res, next) => {
  const parsed = brandingBody.safeParse(req.body);
  if (!parsed.success) {
    return brandingPage(req, res, req.body, parsed.error.issues[0].message, 400);
  }
  try {
    const set = { "branding.productName": parsed.data.productName };
    const unset = {};
    for (const k of ["accent", "supportEmail"]) {
      if (parsed.data[k]) set[`branding.${k}`] = parsed.data[k];
      else unset[`branding.${k}`] = 1;
    }
    await Organization.updateOne(
      { _id: req.msp.org._id },
      { $set: set, ...(Object.keys(unset).length ? { $unset: unset } : {}) }
    );
    return res.redirect("/msp?notice=branding_saved");
  } catch (err) {
    return next(err);
  }
});

router.get("/billing.csv", member("billing.view"), async (req, res, next) => {
  try {
    const month = String(req.query.month || new Date().toISOString().slice(0, 7));
    if (!monthRange(month)) return res.status(400).json({ error: "bad_month" });
    const rows = await billingRows(req.msp.org._id, month);
    res.set("content-type", "text/csv; charset=utf-8");
    res.set("content-disposition", `attachment; filename="domains-${month}.csv"`);
    return res.send(billingCsv(rows));
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
