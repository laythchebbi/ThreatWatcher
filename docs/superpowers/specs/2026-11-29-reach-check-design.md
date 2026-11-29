# "Did it reach us?" check — design (2026-11-29)

Feature 4 of `2026-11-29-feature-research.md`. For a lookalike the analyst has judged real, ask
the customer's Microsoft 365 tenant whether mail from that domain reached staff, and, with
Defender for Office 365 Plan 2, whether anyone clicked a link to it. The sighting then reads
"3 recipients, 1 click".

## What Microsoft Learn says (checked 2026-11-29)

| Claim                                          | Learn source                                           | Result                                                                                                                                                                                                                                                                                                       |
| ---------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Endpoint                                       | List messageTraces (Graph v1.0)                        | `GET https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces`, global cloud only (no GCC High, DoD, 21Vianet).                                                                                                                                                                                 |
| Permission                                     | same page                                              | Application `ExchangeMessageTrace.Read.All`, admin consent. No higher-privileged alternative.                                                                                                                                                                                                                |
| Extra tenant step                              | exchangeMessageTrace resource, onboarding guide        | The tenant must provision a service principal for Microsoft's app `8bd644d1-64a1-4d4b-ae52-2e0cbf64e373`. Until it propagates (up to several hours) calls return 401 "Service principal-less authentication failed".                                                                                         |
| Licensing                                      | onboarding guide, service descriptions                 | Neither page names a licence beyond Exchange Online, and no metering is mentioned. **Not confirmed against a live tenant.**                                                                                                                                                                                  |
| Filter properties (research marked unverified) | exchangeMessageTrace properties                        | `senderAddress`, `recipientAddress`, `fromIP`, `toIP`, `id`, `messageId`, `status`: `eq` only. `subject`: `contains`, `startsWith`, `endsWith`. `receivedDateTime`: `ge`, `le`. **There is no domain or wildcard sender filter**, so the research's "mail from that domain" cannot be one server-side query. |
| 90-day window                                  | List messageTraces, onboarding guide                   | Start no more than 90 days before now, end not after now, each request at most 10 days. No filter means the last 48 hours. `$top` 1 to 5,000 (default 1,000), `@odata.nextLink` paging. 100 requests per 5 minutes per tenant.                                                                               |
| Clicks                                         | UrlClickEvents table; security: runHuntingQuery        | `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery`, application `ThreatHunting.Read.All`. `UrlClickEvents` holds Safe Links clicks (`Timestamp`, `Url`, `ActionType`, `AccountUpn`, `IsClickedThrough`). Advanced hunting is a Defender for Office Plan 2 capability.                          |
| Click window                                   | Graph security API overview; advanced hunting overview | Advanced hunting returns **30 days**, not 90 (90 only with an eligible ISOC licence). 45 calls a minute, 100,000 rows, 3-minute timeout.                                                                                                                                                                     |

Consequence: the mail count pulls every trace in the 90 days (9 slices of 10 days) and matches
the sender domain locally. A 200-person company with 2,000 inbound messages a day has about
180,000 traces in 90 days, which is 36 pages at 5,000, well under the throttle. One sweep serves
every queued lookalike of the account, so ten lookalikes cost the same as one.

## Behaviour

- **Trigger.** A "Check mail" button on each sighting. Pressing it is the analyst's
  confirmation; the base has no "confirmed" state yet (feature 7 may add one, and then it can
  queue the check itself). A check already queued or running is not queued twice.
- **Connection.** Settings → Microsoft 365: directory (tenant) ID, application (client) ID,
  client secret, and a "Defender for Office Plan 2: count clicks" box. The page lists the two
  read-only permissions and the service principal step. The secret is sealed with AES-256-GCM
  under a key derived from `SESSION_PASSWORD` (HKDF, purpose label), shown only as its last
  four characters, never logged. Rotating `SESSION_PASSWORD` makes the stored secret unreadable;
  the page then asks for it again. "Test connection" makes one 48-hour trace call with `$top=1`
  (and one `UrlClickEvents | take 1` when clicks are on) and records the result.
- **What is counted, per lookalike.** Inbound messages whose sender domain is the lookalike or
  a subdomain of it: messages, distinct recipients, delivered, quarantined, filtered as spam,
  failed, first and last time. Outbound messages from staff to the lookalike (a reply to a
  lure is the BEC step that costs money). Clicks in 30 days: clicks, distinct users, allowed,
  blocked, clicked through a warning, first and last time.
- **What is stored.** Counts and timestamps only, in `reachChecks` (one row per sighting).
  Recipient addresses exist only in memory to count distinct recipients and are dropped when
  the sweep ends. Subjects, message IDs and IPs are never read into the result. The click query
  aggregates inside the tenant (`summarize ... dcount(AccountUpn)`), so no user name leaves it.
- **Alert.** When a check finds more recipients, replies or clicks than the previous one, an
  event `mail_reached` is written ("Mail reached staff"): critical when anyone clicked or
  replied, high otherwise. Alerts go out for events, so this becomes the alert once delivery
  (Plan 2 Task 5+) lands.
- **Failures.** Each check stores an error code (`no_connection`, `secret_unreadable`,
  `unauthorized`, `forbidden`, `throttled`, `failed`) shown in plain words with the fix. A click
  query that fails (no Plan 2, no permission) does not fail the mail count. A check left
  `running` for 30 minutes (process restart) reads as failed and can be queued again.

## Guards

- Domains are validated as lowercase LDH or punycode hostnames before they reach KQL, so a
  lookalike can never inject query text.
- The Graph client follows `@odata.nextLink` only when it is on `https://graph.microsoft.com/`,
  so the bearer token is never sent elsewhere.
- One token bucket per tenant at 18 requests a minute (the limit is 20), and 429/503 honour
  `Retry-After` up to 60 seconds, three tries.
- Read-only permissions only; the app never asks for a write scope.

## Calls made while building

- A sweep stops at 2,000 pages (10 million traces) with `too_much_mail` rather than reading
  without end; the page says to use the Exchange admin center for that lookalike.
- `features-base` failed the audit gate on mongoose 8.24.4 (high, GHSA-gg4r-jv3p-qx3c). Like
  the other feature branches, this one pins mongoose 8.24.11 in `app/` and `backend/` in its own
  commit, so the lockfile changes are identical across branches.
- Feature 7 (branch `claude/f07-triage-c059d4`) adds `Rating { label: "confirmed" }`. Once both
  land, a confirm can call `runner.requestCheck` so the check starts without the button.

## Not built here (follow-ups)

- Certificate credentials (Microsoft recommends a CA-issued certificate over a secret for
  production). Secret only for now.
- Automatic checks on confirm and periodic re-checks, once a confirmed state exists.
- Clicks through redirect chains (`UrlChain`) and clicks from Teams are counted only when the
  clicked URL's host is the lookalike.
- One shared Microsoft 365 connection with feature 3 (blocking). Both features need the same
  app registration; merge the two models when both land.

## Files

New: `lib/secret-box.js`, `models/m365Connection.js`, `models/reachCheck.js`,
`services/reach/{graph,message-trace,clicks,index,runner}.js`, `routes/reach.js`,
`views/settings/microsoft.ejs`, `views/partials/reach.ejs`, tests for each.
Shared, small: `app.js` (mount), `routes/domains.js` (load checks, cascade delete),
`services/account.js` (owned models), `views/domain.ejs` (include), `views/settings/_nav.ejs`
(tab), `lib/view-helpers.js` (event label).
