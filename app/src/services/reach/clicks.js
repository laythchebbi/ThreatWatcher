/**
 * Count Safe Links clicks to lookalike domains with advanced hunting (Graph runHuntingQuery,
 * ThreatHunting.Read.All, Defender for Office Plan 2). Advanced hunting keeps 30 days by
 * default (Learn, 2026-11-29), so the click window is 30 days even though mail is 90.
 * The query summarises inside the tenant: only per-domain counts come back, no user names.
 */

const WINDOW_DAYS = 30;
const HOSTNAME =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** Lowercase LDH or punycode hostname; the only text ever put into a query. */
const isHostname = (s) => typeof s === "string" && HOSTNAME.test(s);

/** @param {string[]} domains already checked with isHostname */
function buildQuery(domains) {
  const cases = domains.map((d) => `Host == "${d}" or Host endswith ".${d}", "${d}"`).join(", ");
  return [
    "UrlClickEvents",
    `| where Timestamp > ago(${WINDOW_DAYS}d)`,
    "| extend Host = tolower(tostring(parse_url(Url).Host))",
    `| extend Domain = case(${cases}, "")`,
    '| where Domain != ""',
    "| summarize Clicks = count(), Users = dcount(AccountUpn),",
    '    Allowed = countif(ActionType == "ClickAllowed"), Blocked = countif(ActionType has "Blocked"),',
    "    ClickedThrough = countif(IsClickedThrough == true),",
    "    FirstAt = min(Timestamp), LastAt = max(Timestamp) by Domain",
  ].join("\n");
}

const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const date = (v) => (v && Number.isFinite(Date.parse(v)) ? new Date(v) : null);

const zero = () => ({
  windowDays: WINDOW_DAYS,
  clicks: 0,
  users: 0,
  allowed: 0,
  blocked: 0,
  clickedThrough: 0,
  firstAt: null,
  lastAt: null,
});

/**
 * @param {{ post(path: string, body: any): Promise<any> }} graph
 * @param {string[]} domains
 * @returns {Promise<{ available: boolean, error?: string, byDomain: Map<string, ReturnType<typeof zero>> }>}
 */
async function countClicks(graph, domains) {
  for (const d of domains) if (!isHostname(d)) throw new Error("clicks: invalid domain");
  if (!domains.length) return { available: true, byDomain: new Map() };
  let body;
  try {
    body = await graph.post("/v1.0/security/runHuntingQuery", { Query: buildQuery(domains) });
  } catch (err) {
    const e = /** @type {any} */ (err);
    // 400: the table is unknown when the tenant has no Defender for Office data to hunt.
    const error =
      e?.code === "forbidden" || e?.code === "unauthorized"
        ? e.code
        : e?.status === 400
          ? "no_hunting_data"
          : e?.code === "throttled"
            ? "throttled"
            : "failed";
    return { available: false, error, byDomain: new Map() };
  }
  const byDomain = new Map(domains.map((d) => [d, zero()]));
  for (const r of body?.results || []) {
    if (!byDomain.has(r.Domain)) continue;
    byDomain.set(r.Domain, {
      windowDays: WINDOW_DAYS,
      clicks: num(r.Clicks),
      users: num(r.Users),
      allowed: num(r.Allowed),
      blocked: num(r.Blocked),
      clickedThrough: num(r.ClickedThrough),
      firstAt: date(r.FirstAt),
      lastAt: date(r.LastAt),
    });
  }
  return { available: true, byDomain };
}

module.exports = { countClicks, isHostname, buildQuery, WINDOW_DAYS };
