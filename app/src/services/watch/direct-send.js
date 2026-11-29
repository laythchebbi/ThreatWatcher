/**
 * Direct Send exposure (feature #15, spec 2026-11-29-direct-send-design.md).
 *
 * A customer domain is exposed when its MX sends mail through something other than
 * Exchange Online, the domain is verified in a Microsoft 365 tenant, and DMARC is weaker
 * than p=reject. Anyone can then deliver anonymous mail "from" the domain straight to the
 * tenant's mail.protection.outlook.com endpoint, past the gateway.
 */
const dnsPromises = require("node:dns/promises");

// Exchange Online inbound hosts (Microsoft Learn: DANE article, NDR 5.1.10 / 5.7.1), plus the
// US government and 21Vianet hosts, which were not checked on Learn.
const MICROSOFT_MX_SUFFIXES = [
  ".mail.protection.outlook.com",
  ".mx.microsoft",
  ".mail.eo.outlook.com",
  ".mail.protection.outlook.de",
  ".mail.protection.office365.us",
  ".mail.protection.partner.outlook.cn",
];

const OIDC_TIMEOUT_MS = 10_000;
const HOSTNAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const NO_RECORD = new Set(["ENODATA", "ENOTFOUND", "NXDOMAIN"]);

/** @param {string} host */
function isMicrosoftMx(host) {
  const h = String(host || "")
    .toLowerCase()
    .replace(/\.$/, "");
  return MICROSOFT_MX_SUFFIXES.some((s) => h.endsWith(s) && h.length > s.length);
}

/**
 * @typedef {{ state: "tenant" | "none" | "unknown", tenantId: string | null,
 *   cloud: string | null, regionScope: string | null, error?: string }} Tenant
 */

/**
 * Is the domain verified in an Entra tenant? Public OIDC metadata, no credentials.
 * @param {string} domainName
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [opts]
 * @returns {Promise<Tenant>}
 */
async function lookupTenant(domainName, { fetchImpl = fetch, timeoutMs = OIDC_TIMEOUT_MS } = {}) {
  const name = String(domainName).toLowerCase();
  const none = { tenantId: null, cloud: null, regionScope: null };
  if (!HOSTNAME.test(name)) return { state: "unknown", ...none, error: "not a hostname" };
  const url = `https://login.microsoftonline.com/${encodeURIComponent(name)}/v2.0/.well-known/openid-configuration`;
  let res;
  try {
    res = await fetchImpl(url, {
      signal: AbortSignal.timeout(timeoutMs),
      headers: { accept: "application/json" },
      redirect: "error",
    });
  } catch (err) {
    return { state: "unknown", ...none, error: err.message || "fetch failed" };
  }
  /** @type {any} */
  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  if (res.status === 200 && body && typeof body.issuer === "string") {
    const m = body.issuer.match(/^https:\/\/[^/]+\/([0-9a-f-]{36})\/v2\.0\/?$/i);
    if (m) {
      return {
        state: "tenant",
        tenantId: m[1].toLowerCase(),
        cloud: typeof body.cloud_instance_name === "string" ? body.cloud_instance_name : null,
        regionScope: typeof body.tenant_region_scope === "string" ? body.tenant_region_scope : null,
      };
    }
  }
  if (
    res.status === 400 &&
    body &&
    (body.error === "invalid_tenant" || /AADSTS90002/.test(String(body.error_description)))
  ) {
    return { state: "none", ...none };
  }
  return { state: "unknown", ...none, error: `unexpected answer (HTTP ${res.status})` };
}

/** @returns {Promise<{ policy: string | null, pct: number | null }>} policy null = no record */
async function readDmarc(resolver, domainName) {
  let records;
  try {
    records = (await resolver.resolveTxt(`_dmarc.${domainName}`)).map((p) => p.join(""));
  } catch (err) {
    if (NO_RECORD.has(err.code)) return { policy: null, pct: null };
    throw err;
  }
  const rec = records.find((r) => /^v=DMARC1\b/i.test(r));
  if (!rec) return { policy: null, pct: null };
  const tags = Object.fromEntries(
    rec
      .split(";")
      .map((t) => t.trim().split("="))
      .filter((kv) => kv.length === 2)
      .map(([k, v]) => [k.trim().toLowerCase(), v.trim()])
  );
  const pct = Number.parseInt(tags.pct, 10);
  return {
    policy: (tags.p || "none").toLowerCase(),
    pct: Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 100,
  };
}

/** @returns {Promise<string[] | null>} most preferred MX hosts; [] = no MX; null = lookup failed */
async function preferredMx(resolver, domainName) {
  let rows;
  try {
    rows = await resolver.resolveMx(domainName);
  } catch (err) {
    return NO_RECORD.has(err.code) ? [] : null;
  }
  const usable = rows.filter((r) => r.exchange && r.exchange !== ".");
  if (!usable.length) return [];
  const best = Math.min(...usable.map((r) => r.priority));
  return usable
    .filter((r) => r.priority === best)
    .map((r) => r.exchange.toLowerCase().replace(/\.$/, ""))
    .sort();
}

/**
 * @typedef {{ checkedAt: Date, status: "exposed" | "clear" | "unknown",
 *   mx: string[] | null, mxMicrosoft: boolean | null, tenant: Tenant,
 *   dmarc: { policy: string | null, pct: number | null } | null, reasons: string[] }} DirectSend
 */

/**
 * @param {string} domainName
 * @param {{ resolver?: object, fetchImpl?: typeof fetch, now?: () => Date }} [opts]
 * @returns {Promise<DirectSend>}
 */
async function checkDirectSend(
  domainName,
  { resolver = dnsPromises, fetchImpl = fetch, now = () => new Date() } = {}
) {
  const name = String(domainName).toLowerCase();
  const reasons = [];
  const known = { mx: null, tenant: null, dmarc: null }; // true = condition holds

  const mx = await preferredMx(resolver, name);
  const mxMicrosoft = mx && mx.length ? mx.every(isMicrosoftMx) : null;
  if (mx === null) reasons.push("The MX lookup failed.");
  else if (!mx.length) {
    known.mx = false;
    reasons.push("No MX record, so no gateway sits in front of Microsoft.");
  } else if (mxMicrosoft) {
    known.mx = false;
    reasons.push("MX points to Exchange Online, so Direct Send gets the same filtering.");
  } else {
    known.mx = true;
    reasons.push(`MX points to ${mx.join(", ")}, not to Exchange Online.`);
  }

  let dmarc = null;
  try {
    dmarc = await readDmarc(resolver, name);
  } catch {
    reasons.push("The DMARC lookup failed.");
  }
  if (dmarc) {
    const strong = dmarc.policy === "reject" && dmarc.pct === 100;
    known.dmarc = !strong;
    if (strong) reasons.push("DMARC is p=reject.");
    else if (!dmarc.policy) reasons.push("No DMARC record.");
    else if (dmarc.policy === "reject")
      reasons.push(`DMARC is p=reject but only for pct=${dmarc.pct}.`);
    else reasons.push(`DMARC is p=${dmarc.policy}, weaker than p=reject.`);
  }

  /** @type {Tenant} */
  let tenant = { state: "unknown", tenantId: null, cloud: null, regionScope: null };
  // Skip the OIDC call when the answer cannot change the result.
  if (known.mx !== false && known.dmarc !== false) {
    tenant = await lookupTenant(name, { fetchImpl });
    if (tenant.state === "tenant") {
      known.tenant = true;
      reasons.push(`Verified in Microsoft 365 tenant ${tenant.tenantId}.`);
    } else if (tenant.state === "none") {
      known.tenant = false;
      reasons.push("Not verified in any Microsoft 365 tenant.");
    } else {
      reasons.push(`The tenant lookup failed (${tenant.error}).`);
    }
  }

  const values = Object.values(known);
  const status = values.includes(false)
    ? "clear"
    : values.every((v) => v === true)
      ? "exposed"
      : "unknown";

  return { checkedAt: now(), status, mx, mxMicrosoft, tenant, dmarc, reasons };
}

const CANNOT_SEE = [
  "Whether RejectDirectSend is already on. It is a tenant setting with no public signal, so the flag stays until DMARC reaches p=reject or the MX moves.",
  "Inbound connectors, and whether one already restricts mail to the gateway.",
  "Whether the domain is an accepted domain in Exchange Online. The public sign-in metadata only shows that it is verified in a tenant.",
  "Other domains in the same tenant. Each one needs its own check.",
  "Whether any Direct Send mail arrives today, and whether it is legitimate.",
  "Spoofing that uses another envelope sender and puts this domain only in the From header.",
];

/**
 * What to do about a result: steps (with commands), caveats, and what the check cannot see.
 * Text checked against Microsoft Learn and the Exchange Team blog on 2026-11-29.
 * @param {Pick<DirectSend, "status" | "mx" | "tenant" | "dmarc">} result
 */
function directSendFix(result) {
  const notes = [];
  if (result.tenant && result.tenant.cloud && result.tenant.cloud !== "microsoftonline.com") {
    notes.push(
      `The tenant is in the ${result.tenant.cloud} cloud. Microsoft says Reject Direct Send is not available yet in its US government clouds (GCC High and DoD); use the partner connector there.`
    );
  }
  if (result.status !== "exposed") {
    return { steps: [], caveats: [], notes, cannotSee: CANNOT_SEE };
  }
  const gateway = (result.mx && result.mx[0]) || "your gateway";
  const steps = [
    {
      title:
        "Find the Direct Send mail you still need (scanners, line-of-business apps, the gateway's own relay). The search covers the last 90 days; the Inbound messages report under Reports > Mail flow shows the same.",
      command:
        "Start-HistoricalSearch -ReportTitle DirectSend -ReportType ConnectorReport -ConnectorType NoConnector -Direction Received -StartDate (Get-Date).AddDays(-89) -EndDate (Get-Date) -NotifyAddress <you@your-domain>",
    },
    {
      title: `Accept mail from ${gateway} through a Partner inbound connector bound to its certificate (or its IP addresses), and turn on Enhanced Filtering for Connectors on it. Move any scanner or app to SMTP relay with its own connector.`,
      command:
        'New-InboundConnector -Name "From gateway" -ConnectorType Partner -SenderDomains * -RestrictDomainsToCertificate $true -TlsSenderCertificateName <gateway certificate name> -RequireTls $true',
    },
    {
      title:
        "Reject Direct Send for the organization (Exchange Online PowerShell, Organization Configuration role). It can take 30 minutes to apply; then confirm the value.",
      command:
        "Set-OrganizationConfig -RejectDirectSend $true\nGet-OrganizationConfig | Format-List RejectDirectSend",
    },
    {
      title:
        "Move DMARC to reject for all mail once reports show your real senders pass. This also covers receivers outside Microsoft 365.",
      command: '_dmarc  TXT  "v=DMARC1; p=reject; pct=100; rua=mailto:<reports address>"',
    },
  ];
  const caveats = [
    "RejectDirectSend checks the envelope sender (MAIL FROM) only. It rejects anonymous mail whose envelope sender is one of your accepted domains and that matches no inbound connector; the From header is not checked.",
    "Subdomains of an accepted domain are covered only when that accepted domain has MatchSubDomains turned on.",
    "Mail that leaves the tenant and comes back through a forwarder that does not rewrite the sender (no SRS) is rejected too, unless a partner connector covers the forwarder.",
    "Rejected senders get 550 5.7.68 TenantInboundAttribution; Direct Send not allowed for this organization from unauthorized sources.",
    "There is no switch in the Exchange admin center; it is PowerShell only. It is on by default only for new tenants.",
  ];
  return { steps, caveats, notes, cannotSee: CANNOT_SEE };
}

module.exports = {
  isMicrosoftMx,
  lookupTenant,
  checkDirectSend,
  directSendFix,
  MICROSOFT_MX_SUFFIXES,
};
