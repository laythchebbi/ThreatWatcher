/**
 * "Never alert on …" rules. Each rule is one structured comparison, so the page can say in a
 * sentence why a sighting was hidden and the preview can replay it over past sightings.
 */
const net = require("node:net");
const { normRegistrar, normHost, nameServersOf } = require("./features");
const { normDomain } = require("./import");

const FIELDS = {
  registrar: { label: "Registrar is", help: "as RDAP reports it" },
  nameserver: { label: "Name server is or is under", help: "DNS or RDAP" },
  mx: { label: "Mail server (MX) is or is under", help: "DNS" },
  ip: { label: "IP address is or is inside", help: "an address or a CIDR range" },
};

const OBJECT_ID = /^[a-f0-9]{24}$/;

/** "203.0.113.0/24" or "2001:db8::1" in canonical text, or null. */
function normIp(input) {
  const s = String(input || "")
    .trim()
    .toLowerCase();
  const m = s.match(/^([^/]+)(?:\/(\d{1,3}))?$/);
  if (!m) return null;
  const type = net.isIP(m[1]);
  if (!type) return null;
  if (m[2] === undefined) return m[1];
  const prefix = Number(m[2]);
  if (prefix > (type === 4 ? 32 : 128)) return null;
  return `${m[1]}/${prefix}`;
}

/**
 * Validate and normalise a rule from a form.
 * @param {{ field?: unknown, value?: unknown, domainId?: unknown, note?: unknown }} input
 * @returns {{ ok: true, rule: { field: string, value: string, display: string, domainId: string|null, note: string } } | { ok: false, error: string }}
 */
function parseRule(input) {
  const field = String(input?.field || "");
  if (!Object.hasOwn(FIELDS, field)) return { ok: false, error: "rule_field" };
  const raw = String(input?.value ?? "").trim();
  if (!raw || raw.length > 253) return { ok: false, error: "rule_value" };
  let value = null;
  if (field === "registrar") {
    const v = normRegistrar(raw);
    value = v.length >= 2 && v.length <= 100 ? v : null;
  } else if (field === "ip") {
    value = normIp(raw);
  } else {
    value = normDomain(raw);
  }
  if (!value) return { ok: false, error: "rule_value" };
  const domainId = input?.domainId ? String(input.domainId) : null;
  if (domainId && !OBJECT_ID.test(domainId)) return { ok: false, error: "rule_domain" };
  const note = String(input?.note ?? "")
    .trim()
    .slice(0, 120);
  const display = field === "registrar" ? raw.slice(0, 100) : value;
  return { ok: true, rule: { field, value, display, domainId, note } };
}

const underOrEqual = (host, value) => host === value || host.endsWith(`.${value}`);

/** Cache one BlockList per IP rule value. */
const blockLists = new Map();
function blockListFor(value) {
  let list = blockLists.get(value);
  if (!list) {
    list = new net.BlockList();
    const [addr, prefix] = value.split("/");
    const type = net.isIP(addr) === 6 ? "ipv6" : "ipv4";
    if (prefix === undefined) list.addAddress(addr, type);
    else list.addSubnet(addr, Number(prefix), type);
    if (blockLists.size > 1000) blockLists.clear();
    blockLists.set(value, list);
  }
  return list;
}

/**
 * Does this rule cover this sighting?
 * @param {{ field: string, value: string }} rule
 * @param {any} s
 */
function matchRule(rule, s) {
  switch (rule.field) {
    case "registrar":
      return Boolean(s?.rdap?.registrar) && normRegistrar(s.rdap.registrar) === rule.value;
    case "nameserver":
      return nameServersOf(s).some((h) => underOrEqual(h, rule.value));
    case "mx":
      return (s?.dns?.mx || []).map(normHost).some((h) => underOrEqual(h, rule.value));
    case "ip": {
      const list = blockListFor(rule.value);
      return (s?.dns?.a || []).some((ip) => {
        const type = net.isIP(ip);
        return type ? list.check(ip, type === 6 ? "ipv6" : "ipv4") : false;
      });
    }
    default:
      return false;
  }
}

/** @param {{ name: string, kind: string }[]} entries */
function listIndex(entries) {
  return new Map(entries.map((e) => [e.name, e]));
}

/** The listed entry for a lookalike or one of its parent domains, or null. */
function matchList(index, lookalike) {
  const labels = String(lookalike || "").split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const hit = index.get(labels.slice(i).join("."));
    if (hit) return hit;
  }
  return null;
}

/**
 * Why this sighting would be hidden, or null. Lists first (they name the exact domain),
 * then rules for all domains or for this one.
 * @param {{ rules: any[], list: Map<string, any> }} triage
 * @param {any} s
 * @param {unknown} domainId
 * @returns {null | { by: string, ruleId?: any, value: string }}
 */
function firstMatch({ rules, list }, s, domainId) {
  const listed = matchList(list, s?.lookalike);
  if (listed) return { by: listed.kind, value: listed.name };
  const scope = String(domainId);
  for (const r of rules) {
    if (r.domainId && String(r.domainId) !== scope) continue;
    if (matchRule(r, s)) return { by: "rule", ruleId: r._id, value: r.display || r.value };
  }
  return null;
}

/** "Registrar is GoDaddy.com, LLC" for the page. */
const describeRule = (r) => `${FIELDS[r.field]?.label || r.field} ${r.display || r.value}`;

module.exports = {
  FIELDS,
  parseRule,
  matchRule,
  listIndex,
  matchList,
  firstMatch,
  describeRule,
  normIp,
};
