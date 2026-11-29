# "Is this really us?" page — design (feature 19, 2026-11-29)

Row 19 of `2026-11-29-feature-research.md`. A public page per customer where the customer's own
clients paste a URL, an email address or a phone number and get one of three answers. A report
button stores the submission for the report-a-phish inbox (Plan 5 item 2 in
`2026-10-31-intelligence-roadmap.md`), which is not built yet.

## What the visitor sees

`/check/<slug>`, English or French (`?lang=fr`, else `Accept-Language`, else English; Quebec
French). One input, one button. The answer is one of:

| Verdict    | When                                                                                        |
| ---------- | ------------------------------------------------------------------------------------------- |
| `ours`     | The host, the email domain or the phone number is on the customer's owned list.             |
| `impostor` | The host or email domain is a confirmed sighting, or the number is on the scam-number list. |
| `unknown`  | Anything else. "Not recognised, be careful."                                                |

Owned wins over impostor: the customer's own list is the stronger statement. Every `ours` answer
still says what the check cannot prove (a link can hide another address, senders and caller ID
can be faked). The page repeats back only what it checked (the parsed host, domain or digits),
escaped, and nothing from the customer's data beyond the verdict.

`impostor` and `unknown` answers show a report form: optional note (1000 characters) and optional
contact address. Reports land in `phish_reports`.

## Decisions made here (owner approved the row; these are the calls inside it)

- **"Confirmed sighting".** There is no confirm action on this base (feature 7 triage may add
  one). Until then a sighting counts as a known impostor when its state is `open` and its severity
  is `high` or `critical` (a live page, a login mimic, or a brand lookalike that can send mail).
  Inactive sightings still count: an old email from a taken-down impostor is still an impostor.
  The rule is one exported predicate, `IMPOSTOR_QUERY` in `services/check/lookup.js`, so triage
  can swap it for an explicit flag.
- **Owned domains are listed, not inferred.** Watched domains are only a suggestion: the first
  time the settings page opens, the textarea is prefilled with them, and nothing is matched until
  the customer saves. A watched domain might one day be a supplier's (feature 8).
- **Subdomains match.** `login.acme.com` is ours when `acme.com` is owned; `acme.com.evil.net` is
  not. Same rule for sightings. `https://acme.com@evil.net/` checks `evil.net` (WHATWG URL parser).
  IP-address hosts are always `unknown`.
- **Phone matching.** Digits only; a leading `00` is read as `+`. Two numbers match when the
  digits are equal, or one ends with the other, the shorter has at least 7 digits and the extra
  prefix is a country code (1 to 3 digits), optionally after dropping one national trunk `0`
  (so `+33 1 23 45 67 89` matches `01 23 45 67 89`). Phone impostors come from a "known scam
  numbers" list in settings, since sightings are domains only.
- **Unguessable link.** The slug is 12 random base32 characters, not the company name, so the set
  of customers cannot be enumerated. "New link" in settings issues a fresh one; the old stops
  working. Unknown, malformed and disabled slugs all get the same 404.
- **Display name is required** to turn the page on ("Is this really <name>?"); it defaults to the
  profile's company.
- **A verified email is required** to switch the page on.

## Open risk before public launch

The page is hosted on our domain, so it lends our credibility to whatever the owner lists. Nothing
here proves the owner holds the domains or numbers they list: a fresh account could publish
"Is this really <a bank>?" and answer "This is us" for its own phishing domain. The verified-email
gate only slows that down. Before customers' clients are pointed at these pages, gate the switch
on proof of ownership (a DNS TXT record on each listed domain, or an admin approval step). That
needs a domain-verification flow this base does not have (feature 11's free scan plans one).

## Abuse and safety

- Lookup and report are POSTs, so pasted addresses stay out of URLs, logs and history.
- Rate limits (in memory, fixed window, per IP after `trust proxy`): lookup 30 per 10 minutes per
  IP and 1000 per hour per page; report 5 per hour per IP and 200 per day per page. Over the limit
  the page renders a 429 in the visitor's language.
- Report form protection, on top of the app-wide `originCheck`: the POST must carry an `Origin`
  or `Referer` from our own host (no header is refused here, unlike the app-wide rule), and a form
  token, HMAC-SHA256 over slug, issue time and the checked value with a key derived from
  `SESSION_PASSWORD` (HKDF, own label), valid one hour. A report can only follow a lookup of the
  same value on the same page. The verdict is recomputed server-side, never taken from the form.
  A hidden honeypot field drops bot submissions while answering as if stored.
- Every value renders through EJS `<%= %>`. `Cache-Control: no-store`, `X-Robots-Tag: noindex`
  and a robots meta tag on every response.
- `phish_reports` stores an HMAC of the visitor's IP (same derived key family), not the IP.

## Data

- `CheckPage` (`check_pages`, new model): `userId` (unique), `slug` (unique), `enabled`,
  `displayName`, `ownedDomains[]`, `ownedPhones[]`, `impostorPhones[]`, timestamps.
- `PhishReport` (`phish_reports`, new model): `userId`, `source` (`check_page`; the mail inbox
  adds `mail`), `kind` (`url`, `email`, `phone`), `value` (as typed, 2048 max), `subject` (parsed
  host or digits), `verdict`, `note`, `contact`, `lang`, `ipKey`, `status` (`new`, `reviewed`),
  timestamps. Index `{ userId, createdAt: -1 }`.
- Both are added to account deletion (`services/account.js` `ownedModels`).

## Settings

`/settings/check`, a new tab "Check page": on/off, display name, owned domains (one per line,
100 max), owned numbers (50 max), known scam numbers (50 max), the public link with "New link",
and the 25 latest reports (escaped, never linked).

## Not in scope

Email or alert on a new report (spam vector; the inbox plan decides), a review workflow, embedding
the check on the customer's own site, custom domains for the page.
