# Ticketing and Paging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use
> checkbox (`- [ ]`) syntax for tracking.

**Goal:** Jira Cloud, ServiceNow and PagerDuty connector kinds as formatter and client modules
that match Plan 2's connector interfaces, with the sighting ID as the dedup key.

**Spec:** `docs/superpowers/specs/2026-11-29-ticketing-paging-design.md`.

**Tech:** Node 22, CommonJS, zod 4, `node --test`. No new dependency. No live calls: every test
injects a stub `post`.

## Global constraints

- New files only under `app/src/services/alerts/ticketing/` and `app/tests/ticketing-*.test.js`.
- Errors never include a URL, token, password or routing key.
- No onion address in any output.
- Four gates green before the last commit; gate chains abort on failure.

## File map

| File                                                                                 | Responsibility                                       |
| ------------------------------------------------------------------------------------ | ---------------------------------------------------- |
| `app/src/services/alerts/ticketing/common.js`                                        | grouping, keys, facts, clipping, transport wrapper   |
| `app/src/services/alerts/ticketing/jira.js`                                          | Jira settings, ADF formatter, search-then-create     |
| `app/src/services/alerts/ticketing/servicenow.js`                                    | ServiceNow settings, incident formatter, lookup      |
| `app/src/services/alerts/ticketing/pagerduty.js`                                     | PagerDuty settings, Events v2 trigger and resolve    |
| `app/src/services/alerts/ticketing/index.js`                                         | kind registry used by Plan 2's `format` and `sendTo` |
| `app/tests/ticketing-common.test.js`, `-jira`, `-servicenow`, `-pagerduty`, `-index` | stubbed tests                                        |

### Task 1: Common helpers

- [x] Failing tests: `keyFor` gives `tw-sighting-<id>`, `tw-mention-<id>`, `tw-event-<id>`;
      `groupByKey` keeps one group per key with the worst severity and the latest event;
      `stripOnion` removes v3 onion hosts; `clip` never exceeds its limit; `facts` lists
      registrar, registration date, IPs, MX, certificate issuer, page and login form;
      `call` maps 401/403 to `auth_failed`, other non-2xx to `http_<status>`, keeps
      `json`, and never echoes the URL.
- [x] Implement, run, commit `feat(app): ticketing common helpers`.

### Task 2: Jira

- [x] Failing tests: settings schema refuses `http://`, a non-`atlassian.net` host and a bad
      project key, and normalises the URL to its origin; `format` builds `fields.project.key`,
      `issuetype.name`, a summary ≤ 255 with severity, lookalike and domain, labels
      `threat-watcher` and the key, ADF description with a link mark to the deep link only;
      `baseline` gives no tickets; `send` searches with `POST /rest/api/3/search/jql`
      (`labels = "<key>"`), creates with `POST /rest/api/3/issue` and `retry: false` when none,
      comments when one exists, sends Basic `email:token`, stops on `auth_failed`; `check`
      calls `GET /rest/api/3/project/<key>`.
- [x] Implement, run, commit `feat(app): Jira Cloud ticket connector`.

### Task 3: ServiceNow

- [x] Failing tests: settings refuse non-`service-now.com` hosts; `format` builds
      `short_description` ≤ 160, `description`, `impact`/`urgency` from severity,
      `correlation_id` = key, `correlation_display`, optional `assignment_group`, `caller_id`,
      `category`; `send` looks up by `correlation_id`, creates with `retry: false`, or
      `PATCH`es `work_notes` on the found `sys_id`; `check` reads one incident.
- [x] Implement, run, commit `feat(app): ServiceNow incident connector`.

### Task 4: PagerDuty

- [x] Failing tests: settings need a 32-character key and `us`/`eu`; the URL follows the
      region; `format` builds a trigger with `dedup_key` = key, summary ≤ 1024, mapped
      severity, `source` = lookalike, `component` = domain, `class` = latest kind,
      `custom_details`, one link; a group ending in `gone` becomes a resolve with only
      `routing_key`, `dedup_key` and `event_action`; `send` accepts 202 and reports 400;
      `check` triggers `tw-test-<id>` at `info` then resolves it; `resolve()` sends a resolve.
- [x] Implement, run, commit `feat(app): PagerDuty Events v2 connector`.

### Task 5: Registry, integration note, gates

- [x] Failing tests: `KINDS` lists the three; `format`/`send`/`check`/`describe` dispatch by
      kind and refuse an unknown one; `describe` masks the secret to its last 4 characters.
- [x] Implement; write the integration note below; run lint, typecheck, test, audit; commit.

## Integration note (how each kind hooks into Plan 2)

Plan 2 changes, all additive:

1. `models/connector.js`: add `"jira"`, `"servicenow"`, `"pagerduty"` to the `kind` enum and a
   `settings: Schema.Types.Mixed` field. `url` holds the site or instance origin (PagerDuty:
   the regional enqueue URL from `pagerduty.urlFor(region)`), `secret` the API token, password
   or integration key.
2. `services/connectors.js`: `validateTarget(kind, url)` delegates to
   `ticketing.validate(kind, { url, settings, secret })` for the three kinds; `mask` uses
   `ticketing.describe(connector)` for the list row. Secrets are masked after save as for
   webhooks.
3. `services/alerts/send.js`: `safePost(url, body, opts)` grows `opts.method` (default
   `"POST"`; `GET` sends no body), `opts.retry` (default `true`; `false` skips the immediate
   retry) and returns `json` (parsed body, size-capped) next to `ok` and `status`. Honour
   `Retry-After` on 429 for these hosts the way it does for Slack and Discord.
4. `services/alerts/format.js`: `format(kind, input)` returns
   `ticketing.format(kind, input, connector)` for the three kinds. `input.events[i].sighting`
   must be the populated sighting (lean), which the Task 6 fixtures already assume.
5. `sendTo(connector, user, message, deps)`: for the three kinds call
   `ticketing.send(connector, message, { post: safePost })`, then set `lastDeliveredAt` or
   `lastError`/`lastErrorAt` from the result's `ok` and `error`, as for the other kinds.
   Store `results[].ref` (issue key, incident number, PagerDuty key) on the `Delivery` row in an
   additive `ref` field so the page can show it.
6. Send test (`POST /settings/connectors/:id/test`): call `ticketing.check(connector, deps)`
   and set `verifiedAt` on success. Keep the 5-per-hour limit; it matters most for PagerDuty,
   whose test pages someone.
7. Planner (`plan.js`): the three kinds follow the same rules as the others, with one
   addition: a `gone` event reaches PagerDuty connectors whatever their `minSeverity`, so the
   alert resolves. The 4-hour re-notify rule stays and limits Jira comments and ServiceNow
   work notes to one per sighting per 4 hours.
8. Dismissing a sighting in the app (route that sets `state: "dismissed"`): call
   `pagerduty.resolve(connector, sightingId, deps)` for each enabled PagerDuty connector.
9. The connectors page adds the three kinds to the "Add connector" form with their fields
   (`settings.*`), and the help `<details>` explains the API token (Jira), a user allowed to
   create incidents, often through the `itil` role (ServiceNow; confirm with the instance admin) and the Events API v2 integration key (PagerDuty).
10. Mongoose: this branch pins `mongoose` 8.24.11 in `app/` and `backend/` (GHSA-gg4r-jv3p-qx3c),
    the same exact version the other feature branches use, so the lockfile conflict resolves by
    keeping either side and running `npm install`.

Known limits to carry into Plan 2's review:

- Jira search is eventually consistent ("recent updates might not be immediately visible").
  Two sends for the same sighting seconds apart could both miss the first issue and open two.
  The delivery job's 60-second tick and the 4-hour re-notify rule make this unlikely; if it
  shows up, keep the issue key from `Delivery.ref` and skip the search when it is known.
- `safePost` must keep refusing redirects and private addresses for these hosts too. The
  host suffix rules here (`*.atlassian.net`, `*.service-now.com`, the two PagerDuty hosts) are
  on top of that guard, not instead of it.
