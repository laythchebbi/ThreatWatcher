const { Router } = require("express");
const { isValidObjectId } = require("mongoose");
const { requireAuth } = require("../middleware/session");
const { Domain, Sighting, TriageRule, ListedDomain } = require("../models");
const { REASONS } = require("../models/rating");
const { FIELDS, parseRule, describeRule } = require("../services/triage/rules");
const { parseDomainList, KINDS } = require("../services/triage/import");
const { learned, MIN_RATINGS, MIN_PER_CLASS } = require("../services/triage/model");
const { rate, unrate, queue } = require("../services/triage/ratings");
const { hideOpen, releaseRule, releaseListed, previewRule } = require("../services/triage/apply");

const router = Router();
router.use(requireAuth);

const LIST_SHOWN = 100;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

const NOTICES = {
  rated: () => "Rating saved. The model has been retrained.",
  cleared: () => "Rating cleared.",
  rule_saved: (n) => `Rule saved. It hid ${plural(n, "open sighting")}.`,
  rule_deleted: (n) =>
    `Rule deleted. ${plural(n, "sighting")} it hid ${n === 1 ? "is" : "are"} open again.`,
  list_deleted: (n) =>
    `Removed from the list. ${plural(n, "sighting")} ${n === 1 ? "is" : "are"} open again.`,
};

const ERRORS = {
  rule_field: "Choose what the rule compares.",
  rule_value:
    "That value does not fit the field: a registrar name, a host name, or an IP or CIDR range.",
  rule_domain: "Choose one of your domains, or all domains.",
  rule_exists: "That rule already exists.",
  rating_label: "Choose a rating.",
  rating_reason: "Choose a reason from the list.",
};

const wantsJson = (req) => req.accepts(["html", "json"]) === "json";

/** The caller's own sighting by :sid, or a 404. */
async function loadSighting(req, res, next) {
  try {
    const sid = req.params.sid;
    const sighting = isValidObjectId(sid)
      ? await Sighting.findOne({ _id: sid, userId: req.user._id })
      : null;
    if (!sighting) return res.status(404).json({ error: "not_found" });
    res.locals.sighting = sighting;
    res.locals.sightingDomain = await Domain.findById(sighting.domainId).lean();
    return next();
  } catch (err) {
    return next(err);
  }
}

/** A rule's domain must be one of the caller's. */
async function ownsDomain(userId, domainId) {
  return !domainId || Boolean(await Domain.exists({ _id: domainId, userId }));
}

async function renderPage(req, res, extra = {}) {
  const userId = req.user._id;
  const [{ model, rows }, rules, listed, listCounts, domains, hiddenCounts] = await Promise.all([
    queue(userId),
    TriageRule.find({ userId }).sort({ createdAt: 1 }).lean(),
    ListedDomain.find({ userId }).sort({ kind: 1, name: 1 }).limit(LIST_SHOWN).lean(),
    ListedDomain.aggregate([{ $match: { userId } }, { $group: { _id: "$kind", n: { $sum: 1 } } }]),
    Domain.find({ userId }).sort({ name: 1 }).lean(),
    Sighting.aggregate([
      { $match: { userId, state: "ignored", "suppressed.by": { $exists: true } } },
      { $group: { _id: { by: "$suppressed.by", ruleId: "$suppressed.ruleId" }, n: { $sum: 1 } } },
    ]),
  ]);
  const hiddenByRule = new Map(
    hiddenCounts
      .filter((c) => c._id.by === "rule")
      .map((c) => /** @type {[string, number]} */ ([String(c._id.ruleId), c.n]))
  );
  const hiddenByList = hiddenCounts.filter((c) => c._id.by !== "rule").reduce((a, c) => a + c.n, 0);
  const domainName = new Map(domains.map((d) => [String(d._id), d.name]));
  // "Our registrar" and "our name servers" shortcuts from each domain's own RDAP.
  const shortcuts = [];
  const seen = new Set();
  for (const d of domains) {
    const own = /** @type {any} */ (d.ownRdap || {});
    const add = (field, value) => {
      const k = `${field}|${String(value).toLowerCase()}`;
      if (!value || seen.has(k)) return;
      seen.add(k);
      shortcuts.push({
        field,
        value,
        label: field === "registrar" ? "Our registrar" : "Our name server",
      });
    };
    add("registrar", own.registrar);
    for (const ns of own.ns || []) add("nameserver", String(ns).toLowerCase().replace(/\.$/, ""));
  }
  const status = req.query.notice ? NOTICES[String(req.query.notice)] : null;
  res.status(extra.status || 200).render("triage", {
    title: "Triage",
    active: "triage",
    crumbs: ["Watch", "Triage"],
    rows,
    model,
    learned: learned(model && model.status === "ready" ? model : null),
    minRatings: MIN_RATINGS,
    minPerClass: MIN_PER_CLASS,
    rules: rules.map((r) => ({
      ...r,
      sentence: describeRule(r),
      scope: r.domainId ? domainName.get(String(r.domainId)) || "one domain" : "all domains",
      hidden: hiddenByRule.get(String(r._id)) || 0,
    })),
    listed,
    listCounts: Object.fromEntries(listCounts.map((c) => [c._id, c.n])),
    hiddenByList,
    domains,
    domainName,
    shortcuts,
    fields: FIELDS,
    reasons: REASONS,
    kinds: KINDS,
    notice: status ? status(Number(req.query.n) || 0) : null,
    error: ERRORS[String(req.query.error || "")] || null,
    importResult: null,
    ...extra,
  });
}

router.get("/", async (req, res, next) => {
  try {
    await renderPage(req, res);
  } catch (err) {
    next(err);
  }
});

/** `verdict=confirmed:phishing` from the page, or `label` and `reason` from API callers. */
function verdictOf(body) {
  const [label, reason] = body?.verdict
    ? String(body.verdict).split(":")
    : [body?.label, body?.reason];
  return { label: String(label || ""), reason: String(reason || "") };
}

router.post("/sightings/:sid/rate", loadSighting, async (req, res, next) => {
  try {
    const verdict = verdictOf(req.body);
    await rate(req.user, res.locals.sighting, res.locals.sightingDomain, verdict);
    if (wantsJson(req)) return res.json({ ok: true, ...verdict });
    return res.redirect("/triage?notice=rated");
  } catch (err) {
    if (err.code === "rating_label" || err.code === "rating_reason") {
      if (wantsJson(req)) return res.status(400).json({ error: err.code });
      return res.redirect(`/triage?error=${err.code}`);
    }
    return next(err);
  }
});

router.post("/sightings/:sid/clear", loadSighting, async (req, res, next) => {
  try {
    await unrate(req.user._id, res.locals.sighting);
    if (wantsJson(req)) return res.json({ ok: true });
    return res.redirect("/triage?notice=cleared");
  } catch (err) {
    return next(err);
  }
});

/** Parse a rule from a form and check its domain; on failure redirect with the code. */
async function ruleFrom(req, res, input) {
  const parsed = parseRule(input);
  let code = "error" in parsed ? parsed.error : null;
  if ("rule" in parsed && !(await ownsDomain(req.user._id, parsed.rule.domainId)))
    code = "rule_domain";
  if (code) {
    if (wantsJson(req)) res.status(400).json({ error: code });
    else res.redirect(`/triage?error=${code}`);
    return null;
  }
  return "rule" in parsed ? parsed.rule : null;
}

router.get("/rules/preview", async (req, res, next) => {
  try {
    const rule = await ruleFrom(req, res, req.query);
    if (!rule) return undefined;
    const preview = await previewRule(req.user._id, rule);
    const domains = await Domain.find({ userId: req.user._id }, { name: 1 }).lean();
    return res.render("triage-preview", {
      title: "Rule preview",
      active: "triage",
      crumbs: ["Watch", "Triage", "Rule preview"],
      rule,
      sentence: describeRule(rule),
      scope: rule.domainId
        ? domains.find((d) => String(d._id) === rule.domainId)?.name || "one domain"
        : "all domains",
      preview,
    });
  } catch (err) {
    return next(err);
  }
});

router.post("/rules", async (req, res, next) => {
  try {
    const rule = await ruleFrom(req, res, req.body);
    if (!rule) return undefined;
    const userId = req.user._id;
    if (
      await TriageRule.exists({
        userId,
        field: rule.field,
        value: rule.value,
        domainId: rule.domainId,
      })
    ) {
      if (wantsJson(req)) return res.status(409).json({ error: "rule_exists" });
      return res.redirect("/triage?error=rule_exists");
    }
    const saved = await TriageRule.create({ userId, ...rule });
    const n = await hideOpen(userId);
    if (wantsJson(req)) return res.json({ ok: true, id: saved._id, hidden: n });
    return res.redirect(`/triage?notice=rule_saved&n=${n}`);
  } catch (err) {
    return next(err);
  }
});

router.post("/rules/:rid/delete", async (req, res, next) => {
  try {
    const userId = req.user._id;
    const rid = req.params.rid;
    const rule = isValidObjectId(rid) ? await TriageRule.findOne({ _id: rid, userId }) : null;
    if (!rule) return res.status(404).json({ error: "not_found" });
    await TriageRule.deleteOne({ _id: rule._id });
    const n = await releaseRule(userId, rule._id);
    if (wantsJson(req)) return res.json({ ok: true, reopened: n });
    return res.redirect(`/triage?notice=rule_deleted&n=${n}`);
  } catch (err) {
    return next(err);
  }
});

router.post("/lists/import", async (req, res, next) => {
  try {
    const userId = req.user._id;
    const kind = KINDS.includes(String(req.body?.kind)) ? String(req.body.kind) : "owned";
    const parsed = parseDomainList(String(req.body?.text || ""), /** @type {any} */ (kind));
    let added = 0;
    let updated = 0;
    if (parsed.entries.length) {
      const result = await ListedDomain.bulkWrite(
        parsed.entries.map((e) => ({
          updateOne: {
            filter: { userId, name: e.name },
            update: { $set: { kind: e.kind }, $setOnInsert: { userId, name: e.name } },
            upsert: true,
          },
        })),
        { ordered: false }
      );
      added = result.upsertedCount;
      updated = result.modifiedCount;
    }
    const hidden = await hideOpen(userId);
    const summary = {
      added,
      updated,
      duplicates: parsed.duplicates,
      truncated: parsed.truncated,
      invalid: parsed.invalid,
      hidden,
    };
    if (wantsJson(req)) return res.json({ ok: true, ...summary });
    return await renderPage(req, res, { importResult: summary });
  } catch (err) {
    return next(err);
  }
});

router.post("/lists/:lid/delete", async (req, res, next) => {
  try {
    const userId = req.user._id;
    const lid = req.params.lid;
    const entry = isValidObjectId(lid) ? await ListedDomain.findOne({ _id: lid, userId }) : null;
    if (!entry) return res.status(404).json({ error: "not_found" });
    await ListedDomain.deleteOne({ _id: entry._id });
    const n = await releaseListed(userId, entry.name);
    if (wantsJson(req)) return res.json({ ok: true, reopened: n });
    return res.redirect(`/triage?notice=list_deleted&n=${n}`);
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
