// MSP console: who is acting, as which client, and what their role allows.
// Spec docs/superpowers/specs/2026-11-29-msp-console-design.md §2 ("Acting as a client").
const { User, Domain } = require("../models");
const { Membership, Organization } = require("../models/msp");
const msp = require("../services/msp");
const { brandFor } = require("../lib/brand");
const logger = require("../logger");

const DOMAIN_ADD = /^\/domains\/?$/i;
const DOMAIN_DELETE = /^\/domains\/([^/]+)\/delete\/?$/i;
const ACCOUNT_DELETE = /^\/settings\/account\/delete\/?$/i;
const SETTINGS = /^\/settings(\/|$)/i;
// Opened from an email in any browser; it acts on a token, not on req.user.
const SETTINGS_OPEN = /^\/settings\/email\/confirm\//i;
const MSP_PATH = /^\/msp(\/|$)/i;
const LOGOUT = /^\/logout\/?$/i;

const MESSAGES = {
  acting_settings: "Settings are for your own sign-in. Go back to the console first.",
  read_only: "Your role in this MSP is read only.",
  domains_admin: "Only an MSP admin or owner can add or remove a client's domains.",
};

function deny(req, res, code) {
  if (req.accepts(["json", "html"]) === "html") {
    return res
      .status(403)
      .render("error", { title: "Not allowed", status: 403, message: MESSAGES[code] });
  }
  return res.status(403).json({ error: code });
}

async function leaveClient(req) {
  if (req.session && req.session.actingAs) {
    delete req.session.actingAs;
    await req.session.save();
  }
}

/**
 * After readSession. Loads the person's MSP membership; when `session.actingAs` names a
 * client they may open, `req.user` becomes that client and `req.actor` stays the person.
 * Checked on every request, so a removed member loses access at once.
 */
async function mspContext(req, res, next) {
  try {
    req.actor = req.user;
    req.msp = null;
    res.locals.msp = null;
    res.locals.brand = null;
    res.locals.actor = req.user;
    const person = req.user;
    if (!person || person.kind === "workspace") return next();
    const membership = await Membership.findOne({ userId: person._id }).lean();
    const org = membership ? await Organization.findById(membership.orgId).lean() : null;
    if (!membership || !org) {
      await leaveClient(req);
      return next();
    }
    let client = null;
    const actingAs = req.session && req.session.actingAs;
    if (actingAs) {
      const ws = await User.findById(actingAs).catch(() => null);
      if (ws && msp.canOpen(membership, ws)) client = ws;
      else await leaveClient(req);
    }
    req.msp = { org, membership, client };
    res.locals.msp = {
      orgName: org.name,
      role: membership.role,
      client: client ? { id: String(client._id), name: client.clientName } : null,
    };
    res.locals.brand = brandFor(org);
    if (client) {
      // "New since your last visit" follows the person, not the workspace.
      client.prevVisitAt = person.prevVisitAt;
      req.user = client;
    }
    return next();
  } catch (err) {
    return next(err);
  }
}

/** Role guards while inside a client, and the sole-owner check on account deletion. */
async function mspGuard(req, res, next) {
  try {
    const m = req.msp;
    const write = req.method !== "GET" && req.method !== "HEAD";
    if (!m || !m.client) {
      if (write && ACCOUNT_DELETE.test(req.path) && req.actor) {
        // Redirect like the settings route does, whatever the Accept header.
        if (await msp.soleOwnerWithClients(req.actor._id))
          return res.redirect("/msp?error=owner_delete");
      }
      return next();
    }
    if (MSP_PATH.test(req.path) || LOGOUT.test(req.path)) return next();
    if (SETTINGS.test(req.path) && !SETTINGS_OPEN.test(req.path))
      return deny(req, res, "acting_settings");
    if (!write) return next();
    const role = m.membership.role;
    if (!msp.can(role, "client.write")) return deny(req, res, "read_only");
    const del = req.path.match(DOMAIN_DELETE);
    if ((DOMAIN_ADD.test(req.path) || del) && !msp.can(role, "client.domains")) {
      return deny(req, res, "domains_admin");
    }
    if (del) await watchRemoval(m.client, del[1], res);
    return next();
  } catch (err) {
    return next(err);
  }
}

/** Log a client domain for billing once the delete route has removed it. */
async function watchRemoval(ws, id, res) {
  const domain = await Domain.findOne({ _id: id, userId: ws._id })
    .lean()
    .catch(() => null);
  if (!domain) return;
  res.on("finish", () => {
    Domain.exists({ _id: domain._id })
      .then((still) => (still ? null : msp.logDomainRemoval(ws, domain)))
      .catch((err) => logger.warn({ err: { message: err.message } }, "domain removal log failed"));
  });
}

module.exports = { mspContext, mspGuard, leaveClient };
