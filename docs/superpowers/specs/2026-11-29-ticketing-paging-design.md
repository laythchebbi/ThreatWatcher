# Ticketing and paging: Jira Cloud, ServiceNow, PagerDuty (feature 22)

Date: 2026-11-29. Row 22 of `2026-11-29-feature-research.md`. Branch `claude/f22-ticketing-b3d583`,
cut from `features-base`.

## Goal

Three new connector kinds, `jira`, `servicenow` and `pagerduty`, so a sighting opens one Jira
issue, one ServiceNow incident or one PagerDuty alert, and later events for the same sighting land
on that ticket instead of opening another. Opsgenie is out: Atlassian ends support on 2027-04-05
(Atlassian announcement "The evolution of IT operations", checked 2026-11-29).

## Where it sits

Plan 2 Task 5 onward (`docs/superpowers/plans/2026-11-01-account-connectors.md`) builds the
`Connector` model, `format.js`, `safePost` and the delivery job on branch `account-connectors`.
None of that is on `features-base`. This feature ships as self-contained modules that follow the
Plan 2 interfaces and take their HTTP transport as an injected function, so they plug in once
Plan 2 lands. Nothing here touches the watch cycle, models, `app.js` or the views.

```
app/src/services/alerts/ticketing/
  common.js       grouping by sighting, dedup key, facts, clipping, onion stripping, the transport call
  jira.js         settings schema, format, send, check
  servicenow.js   settings schema, format, send, check
  pagerduty.js    settings schema, format, send, check, resolve
  index.js        KINDS, format(kind, input, connector), send(connector, message, deps), check, describe
```

## Interfaces

Input to `format` is Plan 2's `{ type, user, domain, events, baseUrl }`. Each event is a lean
event row; `event.sighting` is the populated sighting when the caller has it (Plan 2's formatter
fixtures already carry "full sighting facts"). Without it, the lookalike comes from
`payload.lookalike`.

`format(kind, input, connector) -> { tickets: Ticket[] } | { test: true }`, where a ticket is
`{ key, sightingId, severity, action, body, update }`, already in the vendor's shape.

`send(connector, message, deps) -> Promise<{ ok, results: Array<{ key, ok, action?, ref?, error? }>, error? }>`.
`deps.post(url, body, { headers, method?, retry? }) -> Promise<{ ok, status?, json?, error? }>`
is the only transport. It is Plan 2's `safePost` with two additive options (`method`, `retry`) and
the parsed JSON body in the result. Tests inject a stub.

`check(connector, deps)` backs Send test. `describe(connector)` gives the masked one-line target
for the connectors page.

## Dedup key

The owner asked for the sighting ID as the dedup key. Key: `tw-sighting-<sightingId>` (36
characters). Events without a sighting (leak mentions) use `tw-mention-<mentionId>`, and an
event with neither uses `tw-event-<eventId>`. One ticket per key, per connector, for the life of
the sighting.

| Kind       | Where the key lives                           | Lookup before create                                                  |
| ---------- | --------------------------------------------- | --------------------------------------------------------------------- |
| Jira       | issue label (labels cannot hold spaces)       | `POST /rest/api/3/search/jql`, `labels = "<key>"` in the project      |
| ServiceNow | `correlation_id` on the incident (task field) | `GET /api/now/table/incident?sysparm_query=correlation_id=<key>`      |
| PagerDuty  | `dedup_key` (native, max 255)                 | none: PagerDuty merges triggers with the same key into the open alert |

Found means update: a Jira comment, a ServiceNow work note (`PATCH`), a repeated PagerDuty
trigger. Not found means create. The lookup matches closed tickets too, so a closed Jira issue
gets a comment rather than a twin. PagerDuty differs by design: after a resolve, a new trigger
with the same key opens a new alert.

## Vendor facts checked on 2026-11-29

Jira Cloud REST v3 (developer.atlassian.com, Issues, Issue search, Issue comments, Basic auth):

- `POST /rest/api/3/issue` with `fields` (`project`, `issuetype`, `summary`, `description`,
  `labels`); `description` takes Atlassian Document Format; 201 returns `{ id, key, self }`;
  errors 400, 401, 403, 422.
- `GET` and `POST /rest/api/3/search` are marked "DEPRECATED, currently being removed". The
  replacement is `POST /rest/api/3/search/jql` with `{ jql, maxResults, fields, nextPageToken,
reconcileIssues }`, response `{ issues, isLast, nextPageToken }`. The page warns that recent
  updates might not be visible yet; `reconcileIssues` takes issue IDs, so it cannot help us
  find an issue we do not know.
- `POST /rest/api/3/issue/{key}/comment` with `{ body: ADF }`; 201.
- Basic auth: `email:api_token`, base64, `Authorization: Basic …`. Password auth is deprecated.
- ADF root `{ version: 1, type: "doc", content: [...] }`; link mark `attrs.href` required.

ServiceNow Table API (Zurich API reference, updated 2025-07-31):

- `POST /api/now/table/incident`, JSON field map, `Accept` and `Content-Type: application/json`,
  201 with `{ result: { sys_id, number, … } }`.
- `GET /api/now/table/incident` with `sysparm_query` (encoded query, `^` for AND),
  `sysparm_fields`, `sysparm_limit`; 200 with `{ result: [] }` when nothing matches.
- `PATCH /api/now/table/incident/{sys_id}`, 200; the page's example writes the `comments`
  journal field.
- The examples use basic auth and string values `"1"`/`"2"`/`"3"` for `impact` and `urgency`.

PagerDuty Events API v2 (docs.pagerduty.com, the old developer.pagerduty.com URLs redirect):

- `POST https://events.pagerduty.com/v2/enqueue`; EU accounts use `events.eu.pagerduty.com`
  (support.pagerduty.com "Service Regions").
- `routing_key` (32-character integration key), `event_action` `trigger|acknowledge|resolve`,
  `dedup_key` ≤ 255, `payload.summary` ≤ 1024, `payload.source`, `payload.severity`
  `critical|error|warning|info`, optional `timestamp`, `component`, `group`, `class`,
  `custom_details`; `links[]` need `href`; `client`/`client_url` only on trigger. Resolve needs
  only `routing_key`, `dedup_key`, `event_action`.
- 202 accepted; 400 do not retry; 429 and 5xx retry later. Payload ≤ 512 KB.
- No retirement of Events API v2 announced.

Not confirmed on a vendor page, so the code treats them as assumptions and the tests pin them:

- Jira `summary` limit of 255 characters (not on the API page). We clip to 255.
- ServiceNow out-of-box lengths: `short_description` 160 and `correlation_id` 100 (community
  answers and a third-party table reference, not ServiceNow docs). We clip to 160; our key is 36.
- ServiceNow `work_notes` written through `PATCH`: the docs show `comments`, the sibling journal
  field. If an instance refuses it, the send reports the error and the ticket still exists.
- ServiceNow priority comes from the impact × urgency lookup, so we set those two and never
  `priority`. The default matrix is not on the page we read.
- ServiceNow hosts other than `*.service-now.com` (for example government clouds) are refused
  until verified.
- Jira scoped API tokens, which use the `api.atlassian.com` gateway, are not covered. Classic
  tokens against `https://<site>.atlassian.net` are.

## Behaviour

Severity mapping:

| Ours     | PagerDuty  | ServiceNow impact / urgency |
| -------- | ---------- | --------------------------- |
| critical | `critical` | 1 / 1                       |
| high     | `error`    | 1 / 2                       |
| medium   | `warning`  | 2 / 2                       |
| low      | `info`     | 2 / 3                       |

Jira has no severity field we can rely on (priority names differ per site), so the issue
carries no priority and the summary names the severity.

Content: summary `[Threat Watcher] HIGH: acme-login.com imitates acme.com`. The body lists
what changed (event kinds with UTC times), then the facts we hold (registrar, registration
date, IP addresses, MX, certificate issuer, page status and title, login form), then a deep
link to `/domains/<domainId>` on `baseUrl`. The lookalike is never made a link. Onion addresses
are removed from every string, as in Plan 2's formatter rule.

Message types:

- `alert` and `digest`: one ticket per key in the batch, at the worst severity in that group.
- `baseline`: no tickets. A first watch can hold hundreds of old lookalikes, and opening one
  ticket each floods the queue. The email connector still sends the "watch started" summary.
- `test`: a check with no side effect for Jira (`GET /rest/api/3/project/<key>`) and ServiceNow
  (`GET` one incident `sys_id`). PagerDuty cannot be checked without an event, so its test
  sends an `info` trigger with key `tw-test-<connectorId>` and resolves it at once.
- A group whose latest event is `gone` resolves the PagerDuty alert and adds a note on Jira and
  ServiceNow. `pagerduty.resolve(connector, sightingId, deps)` is exported for the dismiss
  action.

Failure handling: each ticket is sent on its own and reports its own result; a 401 or 403 stops
the batch (`auth_failed`) because every later call would fail the same way. Create calls pass
`retry: false` so a 5xx on a create that actually succeeded is not repeated inside one send;
the next run's lookup finds the issue. Errors carry no URL, token or body text.

Connector settings, validated with zod (`settings` is an additive field on Plan 2's `Connector`):

| Kind       | `url`                                | `settings`                                                     | `secret`        |
| ---------- | ------------------------------------ | -------------------------------------------------------------- | --------------- |
| jira       | `https://<site>.atlassian.net`       | `email`, `projectKey`, `issueType` (default `Task`)            | API token       |
| servicenow | `https://<instance>.service-now.com` | `username`, optional `assignmentGroup`, `callerId`, `category` | password        |
| pagerduty  | set from `region` (`us` or `eu`)     | `region`                                                       | integration key |

## Calls made here (no owner question needed)

- Dedup against any ticket ever opened for the key, open or closed, for Jira and ServiceNow.
- No Jira priority; no tickets for baseline events.
- Leak-mention events key on the mention ID, because they have no sighting.
- PagerDuty Send test pages for real, with an `info` event that resolves at once.
- ServiceNow basic auth only; OAuth can come later.

## Out of scope

The `Connector` model and page, `safePost`, the planner and the job (Plan 2). Jira Data Center,
Jira Service Management request types, ServiceNow Event Management, the PagerDuty REST API.

## Integration with Plan 2

See "Integration note" in `docs/superpowers/plans/2026-11-29-ticketing-paging.md`.
