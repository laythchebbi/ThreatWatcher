# Direct Send exposure check — design (2026-11-29)

Feature #15 in `2026-11-29-feature-research.md`. A posture check on the customer's own
domains, shown on the domain page next to the email posture grade.

## What it flags

A domain is **exposed** when all three hold:

1. **MX bypasses Microsoft.** The most preferred MX hosts (lowest preference value) are not
   Exchange Online endpoints. Typical cause: a third-party gateway sits in front.
2. **The domain is in a Microsoft 365 tenant.** `GET
https://login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration` returns
   200 with an `issuer` that carries the tenant ID. HTTP 400 with `AADSTS90002` (or
   `invalid_tenant`) means no tenant.
3. **DMARC is weaker than `p=reject`.** Missing, `p=none`, `p=quarantine`, or `p=reject`
   with `pct` below 100.

Why it matters: Direct Send lets anyone deliver anonymous mail straight to the tenant's
`<token>.mail.protection.outlook.com` endpoint, skipping the gateway named in the MX. A
message that claims to come from the customer's own domain then reaches staff mailboxes, and
a DMARC policy short of reject does not stop it.

Status values:

- `exposed`: all three hold.
- `clear`: at least one condition is known to be false (Microsoft MX, no tenant, DMARC
  reject at 100%, or no MX at all).
- `unknown`: no condition is known false and at least one lookup failed (DNS error, OIDC
  timeout or unexpected answer).

### Microsoft MX hosts

From Microsoft Learn (DANE article, NDR 5.1.10 and 5.7.1 articles): `*.mail.protection.outlook.com`,
`*.mx.microsoft` (DNSSEC-enabled MX), and the legacy `*.mail.eo.outlook.com` and
`*.mail.protection.outlook.de`. Also matched, not checked on Learn this session:
`*.mail.protection.office365.us` (US government clouds) and
`*.mail.protection.partner.outlook.cn` (21Vianet).

## The fix shown

Checked on Microsoft Learn on 2026-11-29:

- `Set-OrganizationConfig -RejectDirectSend <Boolean>` exists, "available only in the
  cloud-based service". With `$true`, Exchange Online rejects anonymous messages from your own
  domain to your mailboxes when they match no inbound connector (only connectors that match
  the sender IP or certificate count) and the MAIL FROM (5321.MailFrom) domain is an accepted
  domain. (Set-OrganizationConfig reference, `-RejectDirectSend`.)
- Third-party MX: lock Exchange Online down with a **Partner** inbound connector using
  `-RestrictDomainsToCertificate` (preferred) or `-RestrictDomainsToIPAddresses`, and turn on
  Enhanced Filtering for Connectors. ("Manage mail flow using a third-party cloud service with
  Exchange Online".)
- Learn's Direct Send article says "We're working on an option to disable Direct Send by
  default". It does not give a status for the setting.

Status, from the Exchange Team blog (techcommunity.microsoft.com, first-party but not Learn),
read 2026-11-29:

- "Reject Direct Send now Generally Available in Exchange Online", 2026-11-16: GA for
  worldwide tenants; not available for GCC High and DoD; off by default for existing
  tenants; being turned on by default for new tenants. No Exchange admin center toggle;
  PowerShell only, Organization Configuration role, up to 30 minutes to propagate.
- Rejected messages get `550 5.7.68 TenantInboundAttribution; Direct Send not allowed for
this organization from unauthorized sources`.
- Known issue: mail forwarded out and back without SRS returns with the original sender and
  is rejected unless a partner connector covers it.
- Find existing Direct Send traffic first: `Start-HistoricalSearch ... -ReportType
ConnectorReport -ConnectorType NoConnector -Direction Received` (90 days), or the Inbound
  messages report in the Exchange admin center.

Steps shown on an exposed domain, in order:

1. Find the Direct Send mail you still need (scanners, apps, the gateway's relay).
2. Create a Partner inbound connector for the gateway, restricted to its certificate or IPs,
   with Enhanced Filtering.
3. `Set-OrganizationConfig -RejectDirectSend $true`, then
   `Get-OrganizationConfig | Format-List RejectDirectSend`.
4. Move DMARC to `p=reject` (pct 100).

Caveats shown with the fix: it checks the envelope sender only, not the From header;
subdomains only with MatchSubDomains; the forwarding known issue; not in GCC High and DoD;
the 5.7.68 bounce text.

## What the check cannot see

Shown on the page, not only here:

- Whether RejectDirectSend is already on. It is a tenant setting with no public signal, so a
  domain stays flagged until DMARC reaches reject or the MX moves.
- Inbound connectors, restrictive or not.
- Whether the domain is an accepted domain in Exchange Online. The OIDC answer only shows the
  domain is verified in an Entra tenant.
- Which other domains share the tenant.
- Whether any Direct Send traffic happens today, legitimate or not.
- Spoofing that uses another MAIL FROM domain with this domain in the From header only.

## Shape

- New module `app/src/services/watch/direct-send.js`: `isMicrosoftMx`, `lookupTenant`,
  `checkDirectSend`, `directSendFix`. Its own DMARC read (with `pct`), so `posture.js` stays
  untouched.
- `Domain.directSend` subdocument (add-only): `checkedAt`, `status`, `mx`, `mxMicrosoft`,
  `tenant { state, tenantId, cloud, regionScope }`, `dmarc { policy, pct }`, `reasons`.
- Watch cycle: one fenced step after posture, weekly (own TTL, so existing domains get it on
  their next cycle). The OIDC call uses the cycle's `fetchImpl` with a 10 s timeout.
- Domain page: new partial `partials/direct-send.ejs`, one include in `domain.ejs`; a few
  appended rules in `styles.css` for the command block (existing tokens only).

## Calls made without asking

- **No event or alert.** Adding an event kind means edits to `severity.js`, `view-helpers.js`
  and `event-subject.ejs`, which many sessions touch. The flag shows on the domain page; an
  event is a follow-up.
- **No MX means clear.** The row says the MX bypasses Microsoft; a domain with no MX takes no
  inbound mail through a gateway.
- **Mixed MX:** judged on the most preferred hosts only.
- **No token bucket** for login.microsoftonline.com: one call per domain per week.
- **`p=reject` with `pct` < 100 counts as weaker.**
