# Takedown case tracker (feature #5) — design

Row 5 of `2026-11-29-feature-research.md`. The takedown kit the v2 design plans (spec 7.10
item 1: pre-filled abuse mail to registrar and hosting ASN, a case timeline per threat) is not
built. This feature builds the case model that kit needs and the tracking around it. The kit
later adds abuse contacts from RDAP, screenshots and the evidence package as `attachments`
on the same case.

## What it does

- **Case per lookalike.** Opened by a person from a sighting on the domain page
  (**Takedown** button). One open or watched case per sighting. The sighting's facts
  (registrar, IPs, name servers, MX, certificate, page title, login form) are copied into
  `evidence` so the report text stays stable while the watch cycle moves on.
- **Reports and their status.** Each report is `draft → sent → acknowledged → removed |
refused` (plus `discarded` for a dropped draft). A report is only ever prepared
  automatically; it leaves only when a person ticks "I checked this report" and presses the
  button. API channels submit at that moment; the others show the text, the address and
  the form link, and the person marks it sent.
- **Escalation ladder and follow-ups.** The case holds an ordered list of contacts
  (`ladder`) and the one being waited on (`rung`). When the current contact has not removed
  the site `followUpHours` (default 48, 1 to 720) after the report was sent, or after it was
  acknowledged, the ticker prepares the next contact's draft and logs it. A refusal does the
  same at once. Each report's follow-up fires once (`followedUpAt`).
- **ICANN escalation.** After the last contact, or by hand, an ICANN Contractual Compliance
  complaint is prepared when the registrar had the report through NetBeacon. ICANN takes
  gTLDs only, so two-letter TLDs never escalate. The complaint cannot be marked sent within
  24 hours of the registrar report ("do not report and file with ICANN on the same day").
- **Time to takedown.** Hours from the first report sent in a round to the removal. Every
  removal is kept in `removals[]`; the board shows the median over all of them.
- **90-day recurrence watch.** A removal starts a 90-day watch. The ticker reads the
  sighting the watch cycle keeps current: a page answering 2xx/3xx fetched after the
  removal, or (when the name had stopped resolving) the name resolving again, reopens the
  case, counts a recurrence and prepares the first contact's draft again. 90 quiet days
  close the case.

## Channels (checked 2026-11-29 against the vendors' own docs)

| Channel                       | How it is sent                                                                                  | Facts used                                                                                                                                                                                                                                                                                                                                                                                        |
| ----------------------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Netcraft                      | API on confirm                                                                                  | OpenAPI file `report.netcraft.com/api/v3/api.json`: `POST /report/urls` `{email, reason, urls:[{url, reason}]}` → `{message, uuid}`; no security scheme declared and the official samples send no key; a duplicate within an hour is a 400 carrying the earlier `uuid`; `GET /submission/{uuid}/urls` gives `url_takedown_state` (`not injected`, `not started`, `in progress`, `resolved`).      |
| Cloudflare                    | API on confirm when account ID and token are set; else text for `abuse.cloudflare.com`          | `developers.cloudflare.com/api/resources/abuse_reports/methods/create/`: `POST /accounts/{account_id}/abuse-reports/{report_param}`, Bearer token with "Trust and Safety Write", account needs the abuse-reports entitlement; phishing body `act, email, email2, name, justification (20–5000), urls (newline-separated string), host_notification, owner_notification` → `{abuse_rand, result}`. |
| NetBeacon (registrar)         | Prepared text for the NetBeacon web app                                                         | `api.netbeacon.org` exists and answers 403 "No API key provided", but no public API documentation exists and PIR describes it as for approved participants. So no adapter.                                                                                                                                                                                                                        |
| APWG                          | Prepared text: `reportphishing@apwg.org` or the web form `apwg.org/submissions/report-phishing` | The eCrime Exchange API is for members only.                                                                                                                                                                                                                                                                                                                                                      |
| ICANN Compliance (escalation) | Prepared complaint for `icann-nsp.my.site.com/compliance/s/abuse-domain`                        | ICANN guide of 2025-11-17: gTLDs only, proof of the registrar report, wait a reasonable time, not the same day. RAA 3.18.1 asks registrars to confirm receipt and investigate promptly; 3.18.2 to promptly mitigate with actionable evidence. No fixed deadline exists for ordinary reporters (the 24 h in 3.18.3 is for law-enforcement reports).                                                |

Calls made: none with data. The research read public docs and fetched the Netcraft spec; the
only request to a vendor API was the agent's unauthenticated GET to `api.netbeacon.org/`.

## Decisions taken without the owner

- **Ladder order:** Cloudflare first when the name servers are Cloudflare's, then Netcraft
  (it contacts hosts and registrars itself and feeds blocklists), then NetBeacon, then APWG.
  The person can untick contacts when opening the case; the order stays.
- **Default follow-up 48 h.** ICANN's 2024 advisory uses two business days as an illustration
  for clear phishing; nothing contractual fixes it. Per case and in Takedown settings.
- **Netcraft always offers the API** because it needs no key; the confirm form has "I sent
  it myself" to record a hand-sent report instead (also the way out when an API fails).
- **Cloudflare's owner notification is `send-anon`**, so the site operator never gets the
  reporter's name; the host notification is `send`.
- **Status checks are pressed, not polled.** "Check status" on a Netcraft report reads the
  submission and applies `in progress` → acknowledged, `resolved` → removed. Nothing polls in
  the background. Netcraft may raise a classification days later, so "no threats" is only a
  note, never a refusal.
- **Removal is a person's call** (a channel's answer, a status check, or "Site is down"),
  helped by a hint when the watch cycle sees the name stop resolving. The ticker never marks
  a site removed on its own; it only reopens.
- **English only** for the report text this round. French belongs with the evidence package
  (#10) and scheduled reports (#6).
- **Keys are stored like the HIBP key** (plaintext in Mongo, write-only in the UI). Encrypting
  stored secrets is a cross-cutting change for its own round.

## Data

`takedown_cases` (new): `userId, domainId, sightingId, lookalike, protectedDomain, url,
state (open | removed | closed), ladder[], rung, followUpHours, detectedAt, openedAt,
firstReportAt, removedAt, recurrenceUntil, closedAt, closedReason, recurrences, removals[],
evidence{}, attachments[], reports[], timeline[]`.
`takedown_settings` (new): `userId, reporterName, reporterEmail, followUpHours,
cloudflare{accountId, apiToken}`. Netcraft needs no key and NetBeacon has no public API, so neither has a key field.

Account deletion and domain deletion remove a user's cases and settings.

## Not verified

- Cloudflare's `report_param` path value: the reference names the parameter but lists no
  values; the adapter sends `abuse_phishing` (the same as `act`). Whether `abuse_rand` is the
  id the "get submitted report" endpoint takes is also unstated, so there is no Cloudflare
  status check.
- When Netcraft's API answers 401/403 (the spec lists both without saying when).
- NetBeacon's and APWG's web form fields (the pages did not list them or refused automated
  reads), and the ICANN form itself (TLS error to the fetch tool; fields from ICANN's guide).
- No live submission was made to any channel; every API test uses a stub transport.
