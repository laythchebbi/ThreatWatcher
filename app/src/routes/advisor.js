const { Router } = require("express");
const { requireAuth } = require("../middleware/session");
const { Sighting, Domain } = require("../models");
const { ensureTargets } = require("../services/targets");
const { loadDomain } = require("./domains");
const { advisorQuery, MAX_PASTED, MAX_CHARS } = require("../schemas/advisor");
const HttpError = require("../lib/http-error");
const {
  rankCandidates,
  registeredNames,
  collectAiNames,
  PHISHING_TLDS,
  WEIGHTS,
  COMBO_STRENGTH,
  HIGH_RISK,
} = require("../services/advisor");

const router = Router();
router.use(requireAuth);

/** Defensive registration advisor for one domain (feature 14). Reads stored data only. */
router.get("/:id/advisor", loadDomain, async (req, res, next) => {
  try {
    const parsed = advisorQuery.safeParse(req.query);
    const wantsJson = req.accepts(["html", "json"]) === "json";
    if (!parsed.success && wantsJson)
      throw new HttpError("validation", {
        status: 400,
        code: "validation",
        issues: parsed.error.issues,
      });
    if (req.domain.target == null) {
      await ensureTargets(req.user._id);
      req.domain = await Domain.findById(req.domain._id);
    }
    const domain = req.domain;
    const permuted = /** @type {string[]} */ (domain.lastPermutation || []);
    const sightings = await Sighting.find(
      { domainId: domain._id },
      { lookalike: 1, dns: 1, inactive: 1, rdap: 1, cert: 1, "http.status": 1, state: 1 }
    ).lean();
    const pasted = parsed.success ? parsed.data.ai : [];
    const fromSources = await collectAiNames(domain);
    const result = rankCandidates({
      domain,
      candidates: permuted,
      aiNames: [...fromSources, ...pasted],
      registered: registeredNames(sightings),
    });
    if (wantsJson) {
      return res.json({
        domain: domain.name,
        picks: result.picks,
        highRisk: result.highRisk,
        considered: result.considered,
        excluded: result.excluded,
      });
    }
    return res.status(parsed.success ? 200 : 400).render("advisor", {
      title: `Registration advisor · ${domain.name}`,
      active: "domains",
      crumbs: ["Watch", "Domains", domain.name, "Registration advisor"],
      domain,
      ...result,
      notice: parsed.success
        ? null
        : `Paste at most ${MAX_PASTED} names and ${MAX_CHARS} characters.`,
      pastedText: pasted.join("\n"),
      pastedCount: pasted.length,
      sourceCount: fromSources.length,
      permutations: permuted.length,
      tlds: PHISHING_TLDS,
      weights: WEIGHTS,
      comboStrength: COMBO_STRENGTH,
      highRiskAt: HIGH_RISK,
      maxPasted: MAX_PASTED,
      maxChars: MAX_CHARS,
    });
  } catch (err) {
    return next(err);
  }
});

module.exports = router;
