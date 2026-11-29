const {
  LEGACY_GTLDS,
  LEGACY_WITH_URS,
  LEGACY_WITHOUT_URS,
  RESTRICTED_GTLDS,
  CCTLD_POLICIES,
} = require("./policies");

/** "uk" from "acme.co.uk". */
function tldOf(name) {
  const labels = String(name || "")
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".");
  return labels[labels.length - 1];
}

/**
 * Which dispute policies apply to a lookalike, by its top-level domain.
 * - .ca: CIRA's CDRP only.
 * - legacy gTLDs: UDRP, plus URS where the registry agreement has a URS clause.
 * - other ASCII TLDs of three letters or more: 2012-round new gTLDs, which carry both.
 * - country codes: the registry's policy where it was confirmed, else not guessed.
 * - IDN TLDs: not guessed (some are country codes, some generic).
 * @returns {{ tld: string, kind: string, options: { policy: string }[], checkRegistry: boolean }}
 */
function forumsFor(name) {
  const tld = tldOf(name);
  const result = (kind, policies, checkRegistry = false) => ({
    tld,
    kind,
    options: policies.map((policy) => ({ policy })),
    checkRegistry,
  });
  if (tld === "ca") return result("cctld_ca", ["cdrp"]);
  if (/^[a-z]{2}$/.test(tld)) {
    const policy = CCTLD_POLICIES[tld];
    if (policy === "udrp") return result("cctld_udrp", ["udrp"]);
    if (policy) return result("cctld_policy", [policy]);
    return result("cctld", [], true);
  }
  if (!/^[a-z]{3,63}$/.test(tld) || RESTRICTED_GTLDS.includes(tld))
    return result("unknown", [], true);
  if (LEGACY_WITH_URS.includes(tld)) return result("gtld_legacy_urs", ["udrp", "urs"]);
  if (LEGACY_WITHOUT_URS.includes(tld)) return result("gtld_legacy", ["udrp"]);
  if (LEGACY_GTLDS.includes(tld)) return result("gtld_legacy_unchecked", ["udrp"]);
  return result("gtld_new", ["udrp", "urs"]);
}

module.exports = { forumsFor, tldOf };
