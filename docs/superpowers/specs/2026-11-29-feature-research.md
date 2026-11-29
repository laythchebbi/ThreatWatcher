# Feature research — 2026-11-29

Four research agents looked at the market from four angles: what competitors shipped in
2025–26, what buyers complain about and pay for, what happens after detection (blocking,
takedown, integrations), and new attack techniques with a public signal. They found 66
candidates; merged and de-duplicated, that is 31 features below. Everything already built,
planned (Plan 3 sources and WHOIS, Plans 4 and 5 in `2026-10-31-intelligence-roadmap.md`) or
on the do-not-build list is left out.

Ranking = value to a small or mid-size company (and the MSPs that serve them) against the
size of the work for a 1–2 person team. Sizes: S (days), M (one plan), L (several plans).

Checked here, not only by an agent: `login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration`
returns the tenant ID for a Microsoft 365 domain and `AADSTS90002 tenant not found` for an
unknown one (2026-11-29), so tier 1 item 1 works as described.

## Tier 1 — build next (high value, mostly small, fits the stack)

| #   | Feature                                                            | What it does                                                                                                                                                                                                                                                                                                                                                                                                              | Size     | Why                                                                                                                                                                               |
| --- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **Lookalike "ready to send mail" signals**                         | On each sighting, check SPF includes of mail providers (SendGrid, SES, Mailgun, Microsoft, Google), a `_dmarc` record, DKIM selectors, provider verification TXT records, and whether the domain is verified in a Microsoft 365 tenant (public OIDC metadata). Same tenant ID across lookalikes links them into one campaign.                                                                                             | S        | Fires before the first lure; BEC from fully authenticated lookalikes is the costliest attack on small companies (FBI IC3: $2.77B in 2024). Today we only flag MX.                 |
| 2   | **Own-domain integrity watch**                                     | Change alerts on the customer's own domains: expiry soon, redemption or pending delete, transfer lock removed, registrar or name-server change, DNSSEC off, lame delegation, a certificate from a CA outside the CAA list, and anything in their SPF/MX/CNAME chain that anyone can register. Plus a watch on retired domains for re-registration.                                                                        | S–M      | Small companies lose domains to expiry and hijack more often than to clones. Reuses RDAP, DNS and CT code.                                                                        |
| 3   | **Block confirmed lookalikes in the customer's own Microsoft 365** | Defender for Endpoint / Defender for Business URL and domain indicators through the API, and a signed feed plus a script the customer schedules in their tenant for the Defender for Office Tenant Allow/Block List (no Graph API exists for it; Exchange Online PowerShell only). Ships with guards: confirmed only, never own or partner domains, warn before block, expiry on every entry, nightly cleanup, audit log. | M        | The only control that protects staff the same day. No competitor does it for a customer's existing Microsoft stack; Infoblox, Akamai and Cisco only push into their own products. |
| 4   | **"Did it reach us?" check**                                       | For a confirmed lookalike, ask Microsoft message trace (Graph, no extra licence) who received mail from it in the last 90 days; with Defender for Office Plan 2, who clicked. The alert becomes "3 recipients, 1 click".                                                                                                                                                                                                  | M        | Turns "a lookalike exists" into "your staff got it". Store counts, not message content.                                                                                           |
| 5   | **Takedown case tracker**                                          | Builds on the planned takedown kit: per-report status (sent, acknowledged, removed, refused), follow-ups to the next contact after N hours, multi-channel submission (NetBeacon, Netcraft, Cloudflare abuse API, APWG), escalation to an ICANN complaint, time-to-takedown, and a 90-day recurrence watch that reopens the case. A human confirms before any report goes out.                                             | M        | Detection without closure is the top reason buyers prefer managed services; reviewers complain about slow, incomplete takedowns and sites that come back.                         |
| 6   | **Scheduled reports**                                              | Monthly or quarterly PDF and CSV: new lookalikes, time to detect, reported vs removed, time to removal, posture trend, actions taken. English and French. Shareable without leak data.                                                                                                                                                                                                                                    | M        | Justifies renewal to people who never log in; buyers fix vendor numbers by hand today.                                                                                            |
| 7   | **Triage rules and learning from ratings**                         | Confirm or dismiss with a reason ("partner", "our agency"); rules such as "never alert on our registrar or name servers" with a preview of their effect; import of owned and partner domains; a per-customer model over the structured features (no LLM).                                                                                                                                                                 | S–M      | False positives and weeks of tuning are complaint #1 across ZeroFox, SOCRadar and BrandShield reviews.                                                                            |
| 8   | **Supplier lookalike watch**                                       | The customer lists key suppliers' domains; lookalikes of those go to the finance contact.                                                                                                                                                                                                                                                                                                                                 | S        | Invoice fraud through supplier lookalikes is the BEC pattern insurers pay out on most (Coalition: 60% of 2024 claims were BEC and funds-transfer fraud).                          |
| 9   | **More combosquat words**                                          | Add sso, okta, myapps, helpdesk, servicedesk, ticket, vpn, hr, careers, jobs, recruit, onboarding, payroll to the generator.                                                                                                                                                                                                                                                                                              | S (data) | Help-desk voice phishing and fake-recruiter lures use exactly these (ReliaQuest Feb 2026; FTC job scams +19%).                                                                    |

## Tier 2 — strong next candidates

| #   | Feature                                          | What it does                                                                                                                                                                                 | Size   |
| --- | ------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| 10  | **Evidence package**                             | Zip per incident: WARC capture, screenshot, DNS/RDAP/cert JSON, SHA-256 manifest, RFC 3161 timestamp, custody log, EN/FR summary. Usable for registrars, ICANN, UDRP/CDRP and police.        | M      |
| 11  | **Free domain scan**                             | Public, rate-limited scan: counts of lookalikes, live clones, mail-ready ones, posture grade. Details only after the domain is verified. White-label PDF version for MSPs.                   | S–M    |
| 12  | **Microsoft Sentinel and STIX/TAXII feed**       | Events through the Logs Ingestion API, indicators through the STIX upload API (preview), and a per-customer TAXII 2.1 collection that Sentinel, OpenCTI and MISP can poll. Mark TLP:AMBER.   | M      |
| 13  | **AI-assistant brand watch**                     | Weekly, ask LLM APIs "<brand> login" and "<brand> support phone"; any host not owned by the customer becomes a sighting, any unregistered one goes to the advisor.                           | S–M    |
| 14  | **Defensive registration advisor**               | Ranks unregistered high-risk permutations (and names AI assistants invent) and suggests the short list worth buying. No affiliate links.                                                     | S      |
| 15  | **Direct Send exposure check**                   | Flags customers whose MX bypasses Microsoft while their domain sits in a tenant and DMARC is weaker than reject; shows the `RejectDirectSend` fix.                                           | S      |
| 16  | **Brand as a subdomain of a generic domain**     | CT names like `acme.sso.guide` or `acme.okta.guide` that dnstwist cannot see.                                                                                                                | M      |
| 17  | **ClickFix page detector**                       | Flags fetched pages that copy a command to the clipboard and tell the user to press Win+R or paste. No credential form, so Plan 4 misses it.                                                 | S      |
| 18  | **Phone, payment and chat-handle extraction**    | Pull support numbers, IBANs and WhatsApp/Telegram handles from lookalike pages and leak mentions; a shared number links lookalikes.                                                          | S      |
| 19  | **"Is this really us?" page**                    | A hosted page where the customer's own clients paste a URL, email or phone number to check it, with a report button feeding the planned report-a-phish inbox.                                | S      |
| 20  | **Staff briefing card**                          | One page per confirmed lure: screenshot, domain and the tells, ready to send to staff.                                                                                                       | S      |
| 21  | **Clone beacon**                                 | A CSS or image snippet for the customer's own login pages; when it loads from a foreign host, we alert with that host. Not for Microsoft 365 sign-in (custom CSS is being retired in Entra). | S      |
| 22  | **Ticketing and paging**                         | Jira, ServiceNow, PagerDuty (dedup key = sighting id). Skip Opsgenie (support ends 2027-04-05).                                                                                              | S each |
| 23  | **QR-code decoding in the report-a-phish inbox** | Decode images, PDF pages, HTML-table and split codes; extracted URLs enter the pipeline.                                                                                                     | S–M    |
| 24  | **Domain recovery dossier**                      | Maps evidence to the UDRP elements and names the forum (WIPO, URS, CIRA CDRP for .ca). "Not legal advice."                                                                                   | S      |

## Tier 3 — later or niche

| #   | Feature                                                                                                                                            | Note                                                                                                                       |
| --- | -------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| 25  | **MSP console** (many clients, white-label, PSA tickets for ConnectWise, Autotask, HaloPSA, per-domain billing)                                    | L. Needs organisations and roles, a current non-goal. Biggest sales channel for small companies; plan it as its own round. |
| 26  | **DNS-filter push** (Cloudflare Gateway, Umbrella, NextDNS, RPZ feed, Windows DNS policy script)                                                   | S–M each; same guards as #3.                                                                                               |
| 27  | **Microsoft 365 tenant connector** for consent and device-code phishing (risky app grants, device-code sign-ins, missing Conditional Access block) | M–L; customer consent, read-only.                                                                                          |
| 28  | **Code-host and package watch** (GitHub/GitLab impersonation; npm, PyPI, NuGet names)                                                              | S–M; only for customers with developers.                                                                                   |
| 29  | **Compliance evidence export** (PCI DSS 5.4.1, ISO 27001 A.5.7, NIS2 Art. 23 timeline, Quebec Law 25 register fields)                              | M; say "supports evidence for", never "compliant".                                                                         |
| 30  | **MCP server** (read-only "list open threats", structured fields only)                                                                             | S; a sales point more than a need.                                                                                         |
| 31  | **Executive name watch** (VIP names in new registrations, certificates and leak mentions; opt-in with consent)                                     | S; personal data under Law 25.                                                                                             |

## Do not build

- **Decoy credentials into phishing forms:** active interaction with criminal infrastructure, and a possible patent conflict (Allure).
- **urlscan.io data in the product** without an OEM licence; **Docker Hub search, Chrome/Edge store scraping, Google AI Overviews scraping, `getuserrealm.srf`:** no documented API for this use.
- **Opsgenie** (retiring), **PhishTank submission** (registrations closed since 2020), **Graph `tiIndicators`** and the legacy Sentinel indicator API (deprecated).
- **Open-redirect testing of customer sites** unless explicitly authorised in the terms, on verified domains only.

## Packaging the research points to

- No competitor serves a 10-to-200-person company with a published price that both detects
  and takes down. Enterprise vendors hide prices and meter takedowns (ZeroFox: $33,500 a year,
  non-cancellable, $17 per takedown above 250); cheap tools stop at the alert.
- Reference points: Phish.Report $500/month, Brand Protector $199/month, DNSArchive from
  $20/month; DMARC vendors keep lookalike monitoring in enterprise tiers only.
- Edge to claim: public monthly prices, no takedown metering, Microsoft 365 blocking built in,
  explainable severity with a published false-positive rate, and French-language evidence
  (rare; only CybelAngel just added it).

## Caveats

- Reddit, G2, Gartner and TrustRadius refused automated reads; buyer complaints come from AWS
  Marketplace review pages (which repost G2), PeerSpot, Hacker News and vendor pages.
- Agents marked unverified: NetBeacon and Netcraft API docs; whether a service principal can
  hold the Tenant AllowBlockList Manager role; message-trace filter properties; current URS
  fee; whether DigiCert's public timestamp authority is still free. Check before building on them.
- No endpoint was exercised except the Microsoft OIDC check above.
