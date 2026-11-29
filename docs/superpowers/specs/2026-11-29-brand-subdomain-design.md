# Brand as a subdomain of a generic domain (feature #16) — design

Date: 2026-11-29. Branch `claude/f16-brand-subdomain-0d2812`, cut from `features-base`.
Row 16 of `2026-11-29-feature-research.md`.

## Problem

Attackers register a neutral domain (`sso.guide`, `okta.guide`, `support-desk.net`) and put the
customer's brand in a subdomain: `acme.sso.guide`. dnstwist permutes the customer's own name,
so it never produces these. The CT step already pulls them in: the crt.sh query is
`%<label>%`, and `certCandidates` keeps any name that contains the label. Today such a name
becomes a plain "contains brand" sighting. Nothing says that the brand sits under someone
else's domain, nothing scores the words around it, and the customer's own SaaS tenants
(`acme.okta.com`, `acme.zendesk.com`) land in the same pile as noise.

## What gets built

A pure module, `app/src/services/watch/brand-subdomain.js`, run on the names the CT step
already keeps (`certCandidates`: similar names, punycode, and names containing the domain's
first label). No new provider calls, so the crt.sh and Cert Spotter buckets in
`providers.js` and the 6 h label cache apply unchanged.

1. **Split the host** with the ICANN section of the Public Suffix List (`tldts` 7.5.2,
   private section off): `acme.sso.co.uk` gives registered domain `sso.co.uk` and subdomain
   `acme`. The private section stays off on purpose, so `acme.azurewebsites.net` splits into
   `azurewebsites.net` + `acme` and is treated as a brand on a shared platform.
2. **Match the brand** in the subdomain labels. Brand terms are the ones the cycle already
   uses (`brandTermsFor`: the domain's first label, that label with hyphens as spaces, the
   customer's terms), normalised the way `termRegex` does it: lower case, runs of spaces and
   hyphens are one separator. A term becomes two DNS forms, joined (`acmecorp`) and
   hyphenated (`acme-corp`). A subdomain label matches when it equals a form, contains it
   as whole hyphen tokens (`acme-login`, `my-acme-corp`), or is the joined form plus a known
   word with no separator (`acmelogin`, `ssoacme`). A bare substring (`acmetools`) does not
   match.
3. **Exclusions**:
   - the host is one of the customer's own protected domains or under one (all of the
     owner's `Domain` rows, not only the one being watched). These hosts also leave the
     cycle's certificate candidates: until now only the watched domain itself was skipped,
     so `acme.acme-partner.com` arrived as a lookalike when the owner protects both;
   - the registered label itself carries the brand (`login.acme-sso.com`): that is an
     ordinary lookalike, already handled by the similarity and substring path;
   - the registered domain is a well-known SaaS tenant domain (list below). These names
     are also removed from the cycle's certificate candidates, so they stop arriving as
     "contains brand" sightings. Existing sightings are left alone.
4. **Score** the host by the words outside the brand: the registered label, the public
   suffix (`.support`, `.login` and similar TLDs count), other subdomain labels and the
   rest of the brand label (`acme-login`). Words are matched as whole hyphen tokens; words
   of 4 letters or more also match inside a token (`ssoportal` gives `portal`); 3-letter
   words match at the start or end of a token (`mysso`). One- and two-letter words (`hr`,
   `it`, `id`, `my`) only match as whole tokens.

   | Category | Weight | Words                                                                                                                                                 |
   | -------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
   | identity | 0.9    | sso, okta, login, logon, signin, auth, idp, adfs, saml, oauth, mfa, 2fa, otp, entra, azuread, onelogin, duo, pingone, password, passwd, myapps        |
   | access   | 0.8    | vpn, citrix, remote, rdweb, webmail, owa, outlook, office, office365, o365, m365, microsoft, sharepoint, onedrive, exchange, mail                     |
   | account  | 0.7    | account, accounts, secure, security, verify, verification, portal, session, billing, invoice, payment, pay, wallet, bank, my, id                      |
   | support  | 0.7    | support, helpdesk, servicedesk, help, ticket, tickets, desk, it, itsupport, service, services, care, contact                                          |
   | hr       | 0.6    | hr, payroll, careers, jobs, recruit, recruiting, hiring, onboarding, benefits, staff, employee, intranet                                              |
   | hosting  | 0.5    | azurewebsites, herokuapp, netlify, vercel, pages, firebaseapp, web, workers, glitch, repl, ngrok, onrender, github, gitlab, blogspot, wixsite, weebly |

   Score = the highest matched weight, plus 0.1 for each further category, capped at 1.
   No word at all gives 0.3: a brand under an unrelated domain still deserves a look.

5. **Sighting and event.** The host stays the sighting's `lookalike` (it is what DNS and
   the page fetch use). A new optional field `Sighting.brandSubdomain` holds
   `{ registered, label, words, categories, score }`. The first cycle that attaches it raises
   one event `brand_subdomain`: low below 0.5, medium from 0.5, high from 0.8, one step up
   when the host resolves, never above high (critical stays reserved for a live login
   copy). The sighting's severity rises to match. Baseline cycles tag the payload
   `baseline: true` like other quiet events. Ignored sightings get no event; dismissed ones
   only when the new severity is above `dismissedAtSeverity`, which reopens them, matching
   `diffDomain`.
6. **Wildcard DNS.** The cycle drops candidates whose parent answers a random label. For a
   brand subdomain the parent is the attacker's registered domain, and a wildcard there is
   what phishing kits use, so brand-subdomain hosts skip that filter.
7. **View.** The domain page shows a chip "under `<registered>`" on such sightings, and the
   event label is "Brand under another domain".

## SaaS tenant domains ignored

A brand subdomain is how these services name a customer's own tenant, so a hit is far more
likely the customer's account than an attack. Chosen by one rule: the service issues
`<customer>.<service domain>` per tenant, and a tenant is not a free self-service page
anyone can claim under any name.

`okta.com`, `oktapreview.com`, `okta-emea.com`, `onelogin.com`, `auth0.com`, `pingone.com`,
`my.salesforce.com`, `force.com`, `sharepoint.com`, `onmicrosoft.com`, `atlassian.net`,
`zendesk.com`, `freshdesk.com`, `freshservice.com`, `service-now.com`, `slack.com`,
`webex.com`, `zoom.us`, `box.com`, `egnyte.com`, `myworkdayjobs.com`, `bamboohr.com`,
`statuspage.io`, `pagerduty.com`, `cloud.com` (Citrix Workspace), `kayako.com`.

Matching is on the registered domain or a dotted suffix (`acme.my.salesforce.com`,
`acme.lightning.force.com`). Free hosting platforms (`azurewebsites.net`, `github.io`,
`netlify.app` and the rest of the hosting row) are not on this list: anyone can take any
name there, and they carry a large share of phishing pages. A customer whose own app lives
on one of them dismisses that sighting once.

## Limits

- CT only sees names someone put on a certificate. A wildcard certificate `*.sso.guide`
  hides `acme.sso.guide`; this is a CT limit, not a bug.
- The CT step skips labels shorter than 5 characters (`MIN_LABEL`), so a 4-letter brand
  such as `acme` gets no CT query and therefore no brand-subdomain detection. Customer
  terms are matched inside the returned names but are not queried on their own; querying
  them would multiply crt.sh calls against its bucket. Follow-up if wanted.
- An attacker can open a real tenant (`acme.zendesk.com` trial) and stay invisible here.
  Accepted to keep false positives down; triage rules (#7) are the place for exceptions.
- RDAP still runs on the full host, as it does for every sighting; registry RDAP usually
  answers only for the registered domain. Pointing it at `brandSubdomain.registered` is a
  follow-up.
- `tldts-core` is pinned next to `tldts` so the lockfile cannot pull a core release younger
  than the one reviewed. Bump both together.
