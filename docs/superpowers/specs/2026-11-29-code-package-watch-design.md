# Code-host and package watch (feature 28) — design

Date: 2026-11-29. Row 28 of `2026-11-29-feature-research.md`. Branch `claude/f28-code-pkg-d28c1f`,
cut from `features-base`.

## Goal

For customers who opt in, find code-host accounts and packages that pretend to be the brand or
the customer's own packages:

- GitHub organisations and repositories, GitLab groups and projects;
- npm, PyPI and NuGet package names.

Each match becomes a **code sighting**, a sighting of a new kind with its own collection, and new
ones raise a `code_lookalike` event on the dashboard like any other event.

Out of scope: Docker Hub (its Hub API has no search operation, see the research doc's do-not-build
list), reading repository contents, and any takedown flow.

## Sources (checked 2026-11-29)

| Source        | Call                                                                                                                              | Documented limit                                                                                  | Bucket in `providers.js` |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------ |
| GitHub orgs   | `GET api.github.com/search/users?q=<term> in:login type:org&per_page=50`                                                          | Search API: 10 requests/min unauthenticated, 30 authenticated                                     | `github` 10/min          |
| GitHub repos  | `GET api.github.com/search/repositories?q=<term> in:name&per_page=50`                                                             | same bucket                                                                                       | `github`                 |
| GitLab groups | `GET gitlab.com/api/v4/groups?search=<term>&per_page=50` (public groups only without a token)                                     | groups list 50/min; unauthenticated projects list 400 per 10 min; unauthenticated 500/min per IP  | `gitlab` 40/min          |
| GitLab proj.  | `GET gitlab.com/api/v4/projects?search=<term>&per_page=50&simple=true`                                                            | same bucket                                                                                       | `gitlab`                 |
| npm           | `GET registry.npmjs.org/-/v1/search?text=<term>&size=100` (max 250)                                                               | none published; we stay at 60/min                                                                 | `npm` 60/min             |
| PyPI          | `GET pypi.org/pypi/<name>/json` for generated names; PyPI has no supported search API                                             | "no rate limiting at the edge"; asks for a unique User-Agent and no bursts of thousands           | `pypi` 60/min            |
| NuGet         | service index `api.nuget.org/v3/index.json` → `SearchQueryService` `@id` → `?q=<term>&take=100&prerelease=true&semVerLevel=2.0.0` | V3 search "not rate limited currently" (Microsoft Learn, NuGet API rate limits); `take` max 1,000 | `nuget` 60/min           |

Sources: docs.github.com REST search and rate-limit pages; docs.gitlab.com groups, projects and
gitlab.com rate-limit pages; npm `REGISTRY-API.md`; docs.pypi.org JSON API; Microsoft Learn
`nuget/api/search-query-service-resource` and `nuget/api/rate-limits`.

Every call goes through its bucket and the shared 6-hour `labelCache`, keyed by source and query,
so two customers on the same brand cost one call. No tokens are configured: the search endpoints
work without one at this scale, and a token is a later choice (it would raise GitHub search to
30/min). The NuGet search URL comes from the service index and is accepted only when it is
`https://` on a `nuget.org` host. Response bodies over 5 MB are refused.

Links shown in the UI are built by us from the name (`https://github.com/<login>`,
`https://www.npmjs.com/package/<name>` and so on), never taken from the response, so a registry
cannot inject a `javascript:` link.

## Opt-in and setting

New model `CodeWatch` (collection `codewatches`), one per user:

- `enabled` (default false: nothing runs until the customer turns it on);
- `ownPackages`: `{ ecosystem: npm|pypi|nuget, name }`, the customer's real packages (at most 20);
- `ownAccounts`: `{ platform: github|gitlab|npm|pypi|nuget, name }`, the customer's real orgs,
  groups, publisher and owner accounts (at most 20). Results owned by these are skipped;
- `nextRunAt`, `runningSince`, `lastRunAt`, `baselineDoneAt`, `lastErrors[{ source, message }]`.

The page takes the two lists as one entry per line in the form `npm:@acme/sdk` or
`github:acme-corp`.

## Terms

From the user's domains (not supplier domains, once f08 merges): the domain label, the label with
hyphens removed, and the domain's brand terms. Terms are compacted (lowercase, separators
removed); compact terms shorter than 4 characters are dropped. At most 6 terms per user. Each
term remembers its domain, which the event is filed under. Own packages are searched by name too
(at most 8 queries per source per run). Matches that come from an own package are filed under the
user's first domain by case number.

## Matching (`services/codewatch/match.js`, pure)

Names are normalised per ecosystem (PyPI per PEP 503, npm keeps its scope), then compacted.

| Match             | Rule                                                                                      | Severity |
| ----------------- | ----------------------------------------------------------------------------------------- | -------- |
| `own` (skip)      | the exact name of an own package in the same ecosystem, or owned by an own account        | none     |
| `own_confusable`  | same compact form as an own package in the same ecosystem but a different name or scope   | high     |
| `own_typo`        | Damerau-Levenshtein distance 1 (2 for compact names of 8+) from an own package, same eco. | high     |
| `own_elsewhere`   | same compact form as an own package of another ecosystem                                  | medium   |
| `exact`           | compact name equals a brand term                                                          | medium   |
| `typo`            | distance 1 (2 for terms of 8+) from a brand term                                          | medium   |
| `contains`        | compact name contains a term of 5+ characters, or a 4-character term is a whole token     | low      |
| `contains` + risk | as above and a token is a risk word (login, auth, sso, sdk, api, client, secure, verify…) | medium   |

A result created in the last 30 days goes one level up (low to medium, medium to high). Code
sightings never reach critical: a lookalike package is a risk, not a live attack page. GitHub and
GitLab repositories and projects are matched on their own name; the account is matched by the org
and group searches.

## Run and lifecycle (`services/codewatch/run.js`)

A small scheduler (`services/codewatch/scheduler.js`, started from `server.js`) claims one due,
enabled `CodeWatch` a minute, like the domain scheduler, and runs it every 24 hours. Each source is
fenced: a failure is logged, stored in `lastErrors`, and the other sources still run.

- New match: a `CodeSighting` row and a `code_lookalike` event. The first run is the baseline: its
  events carry `payload.baseline: true`.
- Seen again: `lastSeenAt` and the facts are updated, silently. A dismissed sighting reopens with
  an event only when its severity rises above the one it was dismissed at (same rule as domains).
- Not seen: nothing. Search results are capped, so absence is not proof that a package is gone.

`CodeSighting` (collection `codesightings`): `userId`, `domainId`, `platform`, `assetType`
(`org|repo|group|project|package`), `name` (as the source spells it), `key` (the normalised
name), `url`, `owner`, `owners`, `description`, `sourceCreatedAt`, `match { kind, term,
ownPackage, distance }` (`kind`, because a key named `type` is a type declaration to mongoose),
`severity`, `state` (`open|dismissed|ignored`), `dismissedAtSeverity`, `firstSeenAt`,
`lastSeenAt`, `baseline`. Unique on `(userId, platform, key)`. The models are required directly,
not added to `models/index.js`, to keep that shared file out of the merge.

Events: `kind: "code_lookalike"`, `payload { codeSightingId, platform, assetType, name, url,
match, term, ownPackage, baseline?, reopened? }`. The payload has no `lookalike` field on purpose:
sibling features read `payload.lookalike` as a hostname. `partials/event-subject.ejs` shows the
platform and name instead.

Why a new collection and not a `kind` on `Sighting`: every reader of `Sighting` (the domain cycle's
diff, the domain page, the dashboard counters, and the sibling features that block or report
confirmed lookalikes) assumes `lookalike` is a hostname. A separate collection keeps them correct
without a filter in each.

## UI

`/code-watch`, in the Watch section of the sidebar ("Code & packages"): the opt-in switch and the
two lists, last and next run with per-source errors, a "Run now" button (refused within 10 minutes
of the last run), open findings with Dismiss and "Ours" (adds the owner to `ownAccounts` and sets
the row to ignored), and dismissed findings with Reopen. Ops Center classes only; no new colour
tokens.

## Shared files touched

`services/watch/providers.js` (five buckets), `app.js` (mount the route), `nav.js` (one entry),
`server.js` (start the scheduler), `lib/view-helpers.js` (event label), `services/account.js`
(account deletion also deletes `CodeWatch` and `CodeSighting` rows), root lockfile and both
`package.json` (mongoose 8.24.11, same pin as f01 and f07).

## Calls recorded here instead of asking

- Opt-in is per account, the unit the app has today, not per domain.
- Deleting a domain leaves its code sightings (they belong to the account); their events go with
  the domain as today.
- PyPI is probed with generated names (brand plus common suffixes, typo variants of own packages,
  at most 60 a run) because there is no search API.
- Not verified live: PyPI's JSON API returning 404 for a missing project (the docs list only
  200; the code treats 404 as "absent" and any other non-200 as an error), and the exact
  attributes GitLab returns to unauthenticated `projects?simple=true` calls (the code reads only
  `path_with_namespace`, `created_at` and `description`).
