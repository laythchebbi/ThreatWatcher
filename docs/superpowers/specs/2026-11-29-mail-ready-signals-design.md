# Lookalike "ready to send mail" signals: design

Date: 2026-11-29. Feature #1 of `2026-11-29-feature-research.md`. Branch `claude/f01-mail-ready-5cd7d4`,
cut from `features-base`.

## Goal

Today a sighting only says "MX: yes", which means the lookalike can receive mail. A lookalike
that is set up to send authenticated mail is the step right before a BEC lure. For every
resolving sighting the watch cycle now records:

- SPF `include:` mechanisms of the large senders: Google (`_spf.google.com`), Microsoft 365
  (`spf.protection.outlook.com`), SendGrid (`sendgrid.net`), Amazon SES (`amazonses.com`) and
  Mailgun (`mailgun.org`). A null SPF (`v=spf1 -all` with nothing else) is stored as "says it
  sends no mail".
- a `_dmarc` record and its policy;
- DKIM keys under common selectors, with the provider when the selector is a CNAME into a
  provider's zone (Microsoft `*.onmicrosoft.com` and `*.dkim.mail.microsoft`, SendGrid,
  Amazon SES, Mailgun);
- provider verification TXT records: `MS=ms…` (Microsoft 365), `google-site-verification=`
  (Google) and `_amazonses.<name>` (Amazon SES legacy verification);
- whether the name is a verified domain of a Microsoft Entra tenant, from
  `https://login.microsoftonline.com/<name>/v2.0/.well-known/openid-configuration`. A tenant
  answers 200 with `issuer = https://login.microsoftonline.com/<tenant id>/v2.0`; an unknown
  name answers 400 with `AADSTS90002` (InvalidTenantName).

Lookalikes whose tenant IDs match belong to one campaign, across all of the account's
protected domains.

## Checked against vendor documentation (Microsoft Learn, 2026-11-29)

- The `{tenant}` segment of the authority can be "the domain name of the Microsoft Entra tenant
  or the tenant ID" (OpenID Connect on the Microsoft identity platform); "any verified domain"
  works too (Troubleshoot access token signature validation errors).
- AADSTS90002 is `InvalidTenantName`: "the developer attempted to sign in to a tenant derived
  from an email address, but the domain isn't registered" (Entra error codes reference).
- Microsoft 365 SPF is `include:spf.protection.outlook.com` (External DNS records for
  Microsoft 365).
- The domain verification TXT looks like `MS=msXXXXXXXX`, and Microsoft tells customers to
  remove it once the domain is verified (Gather the information you need to create DNS
  records). So a missing `MS=` record says nothing; the OIDC lookup is the real test. `MS=`
  present with no tenant means verification is in progress.
- DKIM selectors for Microsoft 365 are always `selector1._domainkey` and `selector2._domainkey`,
  CNAMEs into `<prefix>.onmicrosoft.com` (old format) or `<prefix>.<x>-v1.dkim.mail.microsoft`
  (new custom domains since May 2025) (Set up DKIM to sign mail from your cloud domain).
- The owner checked the OIDC behaviour live on 2026-11-29 (feature research doc). No live call
  was made from this branch; every test stubs DNS and fetch.

## Decisions taken here (the owner approved the feature as described; these are the open calls)

1. **"Ready to send"** means at least one sending capability: a provider SPF include, a DKIM
   key, or a Microsoft 365 tenant. DMARC and verification TXT records alone are shown but do
   not make a sighting ready (they are preparation, and DMARC is also published by parking
   services).
2. **New event `mail_ready`**, fired once when a sighting becomes ready. Base severity
   **high**. +1 for punycode or a brand substring (the existing rule), +1 when its tenant is
   shared with at least one other lookalike of the account (a campaign). It never gets the MX
   bump, since it is the event that reports mail.
3. **Mail feeds other events too.** The existing "+1 when the lookalike has MX" bump now reads
   "+1 when the lookalike can do mail": MX or ready. One bump at most.
4. **Parked lookalikes are not downgraded** for `mail_ready`: a BEC domain often has no web
   site at all. Old registrations (RDAP registration more than a year ago) are: `mail_ready`
   goes to low, because an old name with working mail is usually an unrelated business. The
   existing stale rule only applies on discovery; this one applies whenever RDAP is known,
   so turning the feature on does not flood old sightings with high events.
5. **Baseline:** `mail_ready` is tagged baseline on the first cycle like `mx_live`.
6. **Rate and cache:** a new `m365` token bucket (30/min) in `providers.js`, and the tenant
   answer cached per name for 6 h in the shared label cache (key `m365:<name>`). Errors are
   not cached. DNS lookups go to the system resolver like the rest of the cycle.
7. **Recheck interval:** a sighting is checked when it has never been checked or its last
   check is more than 24 h old, at most 50 per cycle, highest similarity first.
8. **Fetch path:** the OIDC request goes through a new `fetchGuarded` in `http.js`, which
   reuses the page fetch's SSRF guard and pinned dispatcher, follows no redirect and caps the
   body. The host is fixed, so the guard mostly protects against a poisoned resolver.
9. **A failed tenant lookup keeps the previous tenant ID** so a Microsoft outage does not make
   a sighting look "not ready" and then fire `mail_ready` again.
10. **Campaigns are computed when the page renders**, not stored: the domain page groups the
    account's sightings by `mail.m365.tenantId` and shows each group of two or more.
    `mail.m365.tenantId` gets a partial index with `userId`.
11. **The tenant lookup runs only when the name publishes a mail record** (MX, a non-null SPF,
    DMARC, a DKIM key or a verification TXT). Parked names with nothing cost Microsoft and our
    bucket nothing; without this gate a baseline of a few hundred resolving names waited
    minutes on the 30/min bucket. Such a check is stored with `m365.skipped: true`, and a
    skipped check keeps a tenant found earlier.
12. **A lookalike in the customer's own tenant is the customer's.** Only a tenant admin can
    verify a domain, so a lookalike whose tenant equals the protected domain's tenant is set
    to `ignored` with `mail.ownTenant: true`, once (a manual reopen sticks), and is left out of
    campaigns. The protected domain's tenant is looked up only in cycles where a lookalike has
    a tenant, and is cached like any other answer.

## Data

`Sighting.mail` (new, additive):

```
mail: {
  checkedAt, ready, ownTenant, providers[],
  spf:   { present, nullPolicy, providers[], includes[] (first 10) },
  dmarc: { present, policy },
  dkim:  { selectors[], providers[] },
  verifications[],                       // "microsoft", "google", "ses"
  m365:  { tenantId, region, error, skipped },
}
```

`Event.kind = "mail_ready"`, payload `{ lookalike, mail: { providers, tenantId } }`.

## UI

On the domain page, per sighting: a "mail-ready" warning chip, and evidence lines for mail
(providers), M365 (short tenant ID, "shared with N" when in a campaign), DMARC and DKIM. A
"Mail campaigns" panel appears in the side column when the account has at least one tenant
shared by two lookalikes. Ops Center classes only; no new colour tokens.

## What this cannot do

- Only names that resolve an A record are checked, because the cycle only keeps those. A
  lookalike with MX and TXT records but no A record is not seen. (Pre-existing limit of
  `resolveCandidates`.)
- Amazon SES puts its SPF include on the MAIL FROM subdomain and its DKIM keys under random
  tokens, so SES shows only through `_amazonses`, an apex include, or a guessed selector that
  CNAMEs into `dkim.amazonses.com`.
- SendGrid and Mailgun have no apex verification TXT record; they show through SPF and DKIM.
- Google Workspace verification uses the same `google-site-verification=` record as Search
  Console, so "Google verification" does not prove Workspace.
- The tenant check answers for Microsoft Entra only. Other mail providers have no public
  tenant lookup.
- A campaign forms only within one account; two customers' lookalikes in the same tenant are
  not linked (accounts are isolated by design).
- When a second lookalike joins a tenant later, the first one's earlier `mail_ready` event
  keeps its severity; the campaign panel shows the link.
- A lookalike verified into a tenant that has removed its `MS=` record and publishes no MX,
  SPF, DMARC or DKIM is not looked up (decision 11). Mail from such a domain fails SPF and
  DKIM at the receiver, so it is a weak sender, but the tenant link is missed.
