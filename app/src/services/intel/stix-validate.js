const { TLP_AMBER } = require("./stix");

/**
 * STIX 2.1 checks for the object types this app produces (marking-definition,
 * identity, indicator). Not a general validator: unknown types are an error,
 * so nothing unchecked reaches a consumer. Rules cite STIX 2.1 OS sections.
 */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// 3.2: UTC with "Z"; created/modified need at least millisecond precision.
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const TIMESTAMP_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3,}Z$/;
const INDICATOR_TYPES = new Set([
  "anomalous-activity",
  "anonymization",
  "benign",
  "compromised",
  "malicious-activity",
  "attribution",
  "unknown",
]);
const IDENTITY_CLASSES = new Set([
  "individual",
  "group",
  "system",
  "organization",
  "class",
  "unknown",
]);
const PATTERN_TYPES = new Set(["stix", "pcre", "sigma", "snort", "suricata", "yara"]);
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
const DOMAIN_PATTERN = /^\[domain-name:value = '((?:[^'\\]|\\.)+)'\]$/;

function isId(v, type) {
  if (typeof v !== "string") return false;
  const i = v.indexOf("--");
  if (i < 1) return false;
  return (!type || v.slice(0, i) === type) && UUID.test(v.slice(i + 2));
}

/** RFC 1034 / 5890 A-label domain, as STIX 6.4 requires for domain-name:value. */
function isDomain(v) {
  if (typeof v !== "string" || v.length > 253 || !v.includes(".")) return false;
  return v.split(".").every((l) => LABEL.test(l));
}

function checkTime(errors, obj, key, { required = false, ms = false } = {}) {
  const v = obj[key];
  if (v === undefined) {
    if (required) errors.push(`${key} is required`);
    return;
  }
  if (typeof v !== "string" || !(ms ? TIMESTAMP_MS : TIMESTAMP).test(v) || isNaN(Date.parse(v))) {
    errors.push(`${key} must be a UTC timestamp ending in Z${ms ? " with milliseconds" : ""}`);
  }
}

function checkStringList(errors, obj, key) {
  const v = obj[key];
  if (v === undefined) return;
  if (!Array.isArray(v) || !v.length || v.some((s) => typeof s !== "string" || !s)) {
    errors.push(`${key} must be a non-empty list of strings`);
  }
}

/** Common properties (STIX 3.2) for SDOs and marking definitions. */
function common(errors, obj) {
  if (obj.spec_version !== "2.1") errors.push("spec_version must be 2.1");
  if (!isId(obj.id)) errors.push("id must be <type>--<RFC 4122 UUID>");
  else if (!isId(obj.id, obj.type)) errors.push("id prefix must match type");
  checkTime(errors, obj, "created", { required: true, ms: true });
  if (obj.type !== "marking-definition") {
    checkTime(errors, obj, "modified", { required: true, ms: true });
    if (
      typeof obj.created === "string" &&
      typeof obj.modified === "string" &&
      Date.parse(obj.modified) < Date.parse(obj.created)
    ) {
      errors.push("modified must not be earlier than created");
    }
  }
  if (obj.created_by_ref !== undefined && !isId(obj.created_by_ref, "identity")) {
    errors.push("created_by_ref must be an identity id");
  }
  if (obj.revoked !== undefined && typeof obj.revoked !== "boolean") {
    errors.push("revoked must be a boolean");
  }
  checkStringList(errors, obj, "labels");
  if (
    obj.confidence !== undefined &&
    (!Number.isInteger(obj.confidence) || obj.confidence < 0 || obj.confidence > 100)
  ) {
    errors.push("confidence must be an integer from 0 to 100");
  }
  if (obj.lang !== undefined && !/^[a-z]{2,3}(-[A-Za-z0-9]{1,8})*$/.test(obj.lang)) {
    errors.push("lang must be an RFC 5646 tag");
  }
  const refs = obj.object_marking_refs;
  if (
    refs !== undefined &&
    (!Array.isArray(refs) || refs.some((r) => !isId(r, "marking-definition")))
  ) {
    errors.push("object_marking_refs must list marking-definition ids");
  }
  if (refs?.includes(obj.id))
    errors.push("object_marking_refs must not reference the object itself");
  // Product rule: every object except the TLP marking itself is TLP:AMBER.
  if (obj.id !== TLP_AMBER.id && !(Array.isArray(refs) && refs.includes(TLP_AMBER.id))) {
    errors.push("object_marking_refs must include TLP:AMBER");
  }
}

const byType = {
  "marking-definition"(errors, obj) {
    if (obj.id === TLP_AMBER.id) {
      for (const k of Object.keys(TLP_AMBER)) {
        if (JSON.stringify(obj[k]) !== JSON.stringify(TLP_AMBER[k])) {
          errors.push(`${k} differs from the TLP:AMBER definition`);
        }
      }
    } else if (obj.definition_type !== "tlp" && !obj.extensions) {
      errors.push("definition_type or extensions is required");
    }
  },
  identity(errors, obj) {
    if (typeof obj.name !== "string" || !obj.name.trim()) errors.push("name is required");
    if (obj.identity_class !== undefined && !IDENTITY_CLASSES.has(obj.identity_class)) {
      errors.push("identity_class must come from identity-class-ov");
    }
  },
  indicator(errors, obj) {
    if (typeof obj.pattern !== "string" || !obj.pattern) errors.push("pattern is required");
    else if (obj.pattern_type === "stix") {
      const m = DOMAIN_PATTERN.exec(obj.pattern);
      if (!m) errors.push("pattern must be [domain-name:value = '<domain>']");
      else if (!isDomain(m[1].replace(/\\(.)/g, "$1"))) {
        errors.push("pattern value must be an RFC 1034 domain name");
      }
    }
    if (typeof obj.pattern_type !== "string" || !obj.pattern_type) {
      errors.push("pattern_type is required");
    } else if (!PATTERN_TYPES.has(obj.pattern_type)) {
      errors.push("pattern_type should come from pattern-type-ov");
    }
    checkTime(errors, obj, "valid_from", { required: true });
    checkTime(errors, obj, "valid_until");
    if (
      typeof obj.valid_from === "string" &&
      typeof obj.valid_until === "string" &&
      !(Date.parse(obj.valid_until) > Date.parse(obj.valid_from))
    ) {
      errors.push("valid_until must be later than valid_from");
    }
    if (obj.indicator_types !== undefined) {
      checkStringList(errors, obj, "indicator_types");
      if (
        Array.isArray(obj.indicator_types) &&
        obj.indicator_types.some((t) => !INDICATOR_TYPES.has(t))
      ) {
        errors.push("indicator_types must come from indicator-type-ov");
      }
    }
  },
};

/**
 * @param {any} obj
 * @returns {string[]} problems; empty when valid
 */
function validate(obj) {
  if (!obj || typeof obj !== "object") return ["object expected"];
  const check = byType[obj.type];
  if (!check) return [`type ${JSON.stringify(obj.type)} is not one this app produces`];
  const errors = [];
  common(errors, obj);
  check(errors, obj);
  return errors;
}

module.exports = { validate, isDomain, isId };
