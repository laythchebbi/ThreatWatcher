// Public lookalike scan (spec 2026-11-29-free-scan-design.md). No sign-in; every outbound
// lookup sits behind the limits in services/free-scan/limits.js.
const { Router } = require("express");
const { z } = require("zod");
const { getSession } = require("../middleware/session");
const { normalise } = require("../services/free-scan/domain");
const { windows, LIMITS } = require("../services/free-scan/limits");
const claims = require("../services/free-scan/claims");
const { getScan, requestScan, deps } = require("../services/free-scan");
const { buildReport, reportFilename } = require("../services/free-scan/report");

const router = Router();

const MESSAGES = {
  empty: "Enter a domain name.",
  ip_literal: "Enter a domain name, not an IP address.",
  single_label: "That name is not on the public internet.",
  reserved: "That name is not on the public internet.",
  bad_label: "That is not a valid domain name.",
  bad_tld: "That is not a valid domain name.",
  too_long: "That is not a valid domain name.",
  too_deep: "Enter the registered domain (acme.com), not a subdomain.",
  private_target: "That domain points inside a private network, so it cannot be scanned here.",
  not_found: "That domain has no DNS records.",
  rate_ip: "Too many scans from your address. Try again in an hour.",
  rate_global: "The free scan is at capacity for this hour. Try again later.",
  busy: "Scans are queued up. Try again in a few minutes.",
};

const CHECK_MESSAGES = {
  ok: "Verified. The names are below.",
  not_in_dns:
    "The record is not visible yet. DNS changes can take a few minutes, sometimes an hour, to reach every resolver.",
  no_claim: "That verification request expired. Start a new one.",
};

// Latin-1 printable only: the PDF uses the standard fonts, which cover nothing else.
const byParam = z
  .string()
  .trim()
  .max(60)
  .regex(/^[\x20-\x7E\u00A0-\u00FF]*$/)
  .optional();

const ipOf = (req) => req.ip || "unknown";

/** The DKIM hint in posture findings points at the signed-in domain page. */
const publicFindings = (findings) =>
  (findings || []).map((f) => f.replace(/\s*\(set your selector on this page\)/, ""));

/** The name in the URL must already be normalised; anything else is not a scan page. */
function domainParam(req) {
  const n = normalise(req.params.domain);
  return "name" in n && n.name === req.params.domain ? n.name : null;
}

function claimIdFor(req, domain) {
  const held = req.session?.freeScanClaims;
  return held && typeof held === "object" ? held[domain] : undefined;
}

function renderForm(res, status, { error = null, domain = "" } = {}) {
  return res
    .status(status)
    .render("free-scan/index", { layout: false, title: "Free domain scan", error, domain });
}

router.get("/", (req, res) =>
  renderForm(res, 200, { domain: typeof req.query.domain === "string" ? req.query.domain : "" })
);

router.post("/", async (req, res, next) => {
  const typed = typeof req.body?.domain === "string" ? req.body.domain.slice(0, 300) : "";
  const n = normalise(typed);
  if ("error" in n) return renderForm(res, 400, { error: MESSAGES[n.error], domain: typed });
  try {
    const out = await requestScan(n.name, ipOf(req));
    if ("error" in out) {
      if (out.status === 503) res.set("Retry-After", "120");
      return renderForm(res, out.status, { error: MESSAGES[out.error], domain: n.name });
    }
    return res.redirect(303, `/scan/${n.name}`);
  } catch (err) {
    return next(err);
  }
});

router.get("/:domain", async (req, res, next) => {
  const name = domainParam(req);
  if (!name) return renderForm(res, 404, {});
  try {
    const scan = await getScan(name);
    if (!scan) return renderForm(res, 404, { domain: name });
    const claimId = claimIdFor(req, name);
    const claim = claimId ? await claims.claimFor(claimId, name, { now: deps.now }) : null;
    const verified = Boolean(claim && claim.verifiedAt);
    const check = typeof req.query.check === "string" ? CHECK_MESSAGES[req.query.check] : null;
    res.set("Cache-Control", "no-store");
    return res.render("free-scan/result", {
      layout: false,
      title: `Scan of ${name}`,
      scan,
      findings: publicFindings(scan.posture?.findings),
      verified,
      record: claim && !verified ? claims.txtRecord(claim.token) : null,
      check,
      checkOk: req.query.check === "ok",
      limits: LIMITS,
    });
  } catch (err) {
    return next(err);
  }
});

router.post("/:domain/claim", async (req, res, next) => {
  const name = domainParam(req);
  if (!name) return renderForm(res, 404, {});
  try {
    const scan = await getScan(name);
    if (!scan || scan.status !== "done") return renderForm(res, 404, { domain: name });
    if (!windows.claimIp.hit(ipOf(req))) {
      return renderForm(res, 429, { error: MESSAGES.rate_ip, domain: name });
    }
    const claim = await claims.createClaim(name, { now: deps.now });
    const session = await getSession(req, res);
    const held = { ...(session.freeScanClaims || {}) };
    delete held[name];
    held[name] = String(claim._id);
    const keys = Object.keys(held);
    for (const k of keys.slice(0, Math.max(0, keys.length - LIMITS.claimsPerSession)))
      delete held[k];
    session.freeScanClaims = held;
    await session.save();
    return res.redirect(303, `/scan/${name}#verify`);
  } catch (err) {
    return next(err);
  }
});

router.post("/:domain/claim/check", async (req, res, next) => {
  const name = domainParam(req);
  if (!name) return renderForm(res, 404, {});
  try {
    if (!windows.checkIp.hit(ipOf(req))) {
      return renderForm(res, 429, { error: MESSAGES.rate_ip, domain: name });
    }
    const out = await claims.checkClaim(claimIdFor(req, name), name, {
      resolver: deps.resolver,
      now: deps.now,
    });
    const code = "ok" in out ? "ok" : out.error;
    return res.redirect(303, `/scan/${name}?check=${code}#verify`);
  } catch (err) {
    return next(err);
  }
});

router.get("/:domain/report.pdf", async (req, res, next) => {
  const name = domainParam(req);
  if (!name) return renderForm(res, 404, {});
  try {
    if (!windows.pdfIp.hit(ipOf(req))) {
      return renderForm(res, 429, { error: MESSAGES.rate_ip, domain: name });
    }
    const by = byParam.safeParse(typeof req.query.by === "string" ? req.query.by : undefined);
    if (!by.success) {
      return renderForm(res, 400, {
        error: "The company name must be 60 characters or fewer, Latin letters only.",
        domain: name,
      });
    }
    const scan = await getScan(name);
    if (!scan || scan.status !== "done") return renderForm(res, 404, { domain: name });
    const claimId = claimIdFor(req, name);
    const verified = claimId ? await claims.isVerified(claimId, name, { now: deps.now }) : false;
    const now = deps.now();
    const pdf = buildReport({
      scan: {
        ...scan,
        posture: scan.posture && {
          ...scan.posture,
          findings: publicFindings(scan.posture.findings),
        },
      },
      verified,
      by: by.data || undefined,
      now,
    });
    res.set({
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${reportFilename(name, now)}"`,
      "Cache-Control": "no-store",
    });
    return res.send(pdf);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
