/**
 * "Ready to send mail" signals for a lookalike (feature #1, spec
 * 2026-11-29-mail-ready-signals-design.md): SPF includes of the large
 * senders, DMARC, DKIM keys under common selectors, provider verification
 * TXT records, and whether the name is a verified domain of a Microsoft
 * Entra tenant (public OIDC metadata).
 */
const dnsPromises = require("node:dns/promises");
const { mapBounded } = require("./dns");
const { fetchGuarded } = require("./http");
const { parseDmarc, COMMON_SELECTORS } = require("./posture");
const { buckets: defaultBuckets, labelCache } = require("./providers");

/** SPF include hosts per provider; a host matches itself and its subdomains. */
const SPF_PROVIDERS = [
  ["google", "_spf.google.com"],
  ["microsoft", "spf.protection.outlook.com"],
  ["sendgrid", "sendgrid.net"],
  ["ses", "amazonses.com"],
  ["mailgun", "mailgun.org"],
];

/** DKIM CNAME targets per provider (Microsoft: old and May 2025 formats). */
const DKIM_TARGETS = [
  ["microsoft", "onmicrosoft.com"],
  ["microsoft", "dkim.mail.microsoft"],
  ["sendgrid", "sendgrid.net"],
  ["ses", "dkim.amazonses.com"],
  ["mailgun", "mailgun.org"],
];

const SELECTORS = [...new Set([...COMMON_SELECTORS, "s2", "k2", "smtp", "mta"])];
const MAX_INCLUDES = 10;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const GUID = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/v2\.0\/?$/i;
const OIDC = (name) =>
  `https://login.microsoftonline.com/${encodeURIComponent(name)}/v2.0/.well-known/openid-configuration`;

const hostIs = (host, suffix) => host === suffix || host.endsWith(`.${suffix}`);
const uniq = (xs) => [...new Set(xs)];

function providerOf(host, table) {
  const h = String(host || "")
    .toLowerCase()
    .replace(/\.$/, "");
  const hit = table.find(([, suffix]) => hostIs(h, suffix));
  return hit ? hit[0] : null;
}

async function txt(resolver, name) {
  try {
    return (await resolver.resolveTxt(name)).map((parts) => parts.join(""));
  } catch {
    return [];
  }
}

/**
 * The sending side of an SPF record.
 * @param {string[]} records TXT records at the apex
 * @returns {{ present: boolean, nullPolicy: boolean, providers: string[], includes: string[] }}
 */
function parseSpfSenders(records) {
  const spf = records.find((r) => /^v=spf1(\s|$)/i.test(r));
  if (!spf) return { present: false, nullPolicy: false, providers: [], includes: [] };
  const terms = spf.split(/\s+/).slice(1).filter(Boolean);
  const mechanisms = terms.filter((t) => !/^[-~+?]?all$/i.test(t) && !/^exp=/i.test(t));
  const includes = terms
    .filter((t) => /^[+]?include:/i.test(t))
    .map((t) => t.replace(/^[+]?include:/i, "").toLowerCase());
  const providers = uniq(includes.map((h) => providerOf(h, SPF_PROVIDERS)).filter(Boolean));
  return {
    present: true,
    nullPolicy: mechanisms.length === 0,
    providers,
    includes: includes.slice(0, MAX_INCLUDES),
  };
}

/**
 * DKIM keys under common selectors; a selector that CNAMEs into a provider's
 * zone names that provider. An empty p= is a revoked key and does not count.
 * @returns {Promise<{ selectors: string[], providers: string[] }>}
 */
async function checkDkim(name, { resolver = dnsPromises } = {}) {
  const rows = await Promise.all(
    SELECTORS.map(async (sel) => {
      const host = `${sel}._domainkey.${name}`;
      const recs = await txt(resolver, host);
      if (!recs.some((r) => /(^|;)\s*p=[A-Za-z0-9+/]/.test(r))) return null;
      let provider = sel === "google" ? "google" : null;
      if (!provider && typeof resolver.resolveCname === "function") {
        const target = await resolver.resolveCname(host).then(
          (r) => r[0],
          () => null
        );
        provider = target ? providerOf(target, DKIM_TARGETS) : null;
      }
      return { sel, provider };
    })
  );
  const found = rows.filter(Boolean);
  return {
    selectors: found.map((r) => r.sel),
    providers: uniq(found.map((r) => r.provider).filter(Boolean)),
  };
}

/** Provider verification records: `MS=ms…`, Google site verification, `_amazonses`. */
function verificationsOf(apex, amazonses) {
  const out = [];
  if (apex.some((r) => /^MS=ms\d+/i.test(r))) out.push("microsoft");
  if (apex.some((r) => /^google-site-verification=/i.test(r))) out.push("google");
  if (amazonses.length) out.push("ses");
  return out;
}

/**
 * Is `name` a verified domain of a Microsoft Entra tenant? 200 carries the
 * tenant ID in `issuer`; 400 with AADSTS90002 means no tenant. Both answers
 * are cached for the label cache's TTL; errors are not.
 * @returns {Promise<{ tenantId: string | null, region: string | null, error?: string }>}
 */
async function lookupTenant(name, deps = {}) {
  const { fetchImpl, resolver, buckets = defaultBuckets, cache = labelCache } = deps;
  if (!HOSTNAME.test(String(name))) return { tenantId: null, region: null, error: "bad_name" };
  const key = `m365:${name}`;
  const hit = cache.get(key);
  if (hit) return hit;
  await buckets.m365.take();
  const res = await fetchGuarded(OIDC(name), { fetchImpl, resolver });
  if (res.error) return { tenantId: null, region: null, error: res.error };
  let answer;
  if (res.status === 200) {
    let body;
    try {
      body = JSON.parse(res.text);
    } catch {
      return { tenantId: null, region: null, error: "bad_json" };
    }
    const m = String(body?.issuer || "").match(GUID);
    if (!m) return { tenantId: null, region: null, error: "bad_issuer" };
    answer = {
      tenantId: m[1].toLowerCase(),
      region: typeof body.tenant_region_scope === "string" ? body.tenant_region_scope : null,
    };
  } else if (res.status === 400 && /AADSTS90002/.test(res.text)) {
    answer = { tenantId: null, region: null };
  } else {
    return { tenantId: null, region: null, error: `http_${res.status}` };
  }
  cache.set(key, answer);
  return answer;
}

/** A sending capability: a provider SPF include, a DKIM key or a Microsoft 365 tenant. */
function isReady(mail) {
  if (!mail) return false;
  return Boolean(
    mail.spf?.providers?.length || mail.dkim?.selectors?.length || mail.m365?.tenantId
  );
}

/**
 * Every mail signal for one lookalike. The tenant lookup runs only when the
 * name publishes some mail record (MX, a non-null SPF, DMARC, a DKIM key or
 * a verification TXT), so parked names cost Microsoft nothing.
 * @param {string} name
 * @param {{ resolver?: object, fetchImpl?: Function, buckets?: object, cache?: object, now?: () => Date, mx?: string[] }} [deps]
 */
async function checkMailSignals(name, deps = {}) {
  const { resolver = dnsPromises, now = () => new Date(), mx = [] } = deps;
  const [apex, dmarcTxt, amazonses, dkim] = await Promise.all([
    txt(resolver, name),
    txt(resolver, `_dmarc.${name}`),
    txt(resolver, `_amazonses.${name}`),
    checkDkim(name, { resolver }),
  ]);
  const spf = parseSpfSenders(apex);
  const dmarcFull = parseDmarc(dmarcTxt);
  const verifications = verificationsOf(apex, amazonses);
  const anyRecord =
    mx.length ||
    (spf.present && !spf.nullPolicy) ||
    dmarcFull.present ||
    dkim.selectors.length ||
    verifications.length;
  /** @type {{ tenantId: string | null, region: string | null, error?: string, skipped?: boolean }} */
  const m365 = anyRecord
    ? await lookupTenant(name, { ...deps, resolver })
    : { tenantId: null, region: null, skipped: true };
  const facts = {
    checkedAt: now(),
    spf,
    dmarc: { present: dmarcFull.present, policy: dmarcFull.policy },
    dkim,
    verifications,
    m365,
    providers: uniq([...spf.providers, ...dkim.providers, ...(m365.tenantId ? ["microsoft"] : [])]),
    ready: false,
  };
  facts.ready = isReady(facts);
  return facts;
}

/**
 * Mail signals for many names, `concurrency` in flight; a failing name never stops the rest.
 * @param {string[]} names
 * @param {object} [deps]
 * @param {{ concurrency?: number, mxOf?: (name: string) => string[] | undefined }} [opts]
 */
async function checkMailBatch(names, deps = {}, { concurrency = 8, mxOf = (_name) => [] } = {}) {
  const rows = await mapBounded(names, concurrency, async (name) => {
    try {
      return [name, await checkMailSignals(name, { ...deps, mx: mxOf(name) || [] })];
    } catch {
      return null;
    }
  });
  return new Map(rows.filter(Boolean));
}

module.exports = {
  SPF_PROVIDERS,
  SELECTORS,
  parseSpfSenders,
  checkDkim,
  verificationsOf,
  lookupTenant,
  isReady,
  checkMailSignals,
  checkMailBatch,
};
