# Microsoft Sentinel and STIX/TAXII feed — design (2026-11-29)

Feature #12 of `2026-11-29-feature-research.md`. The owner approved the row as written, so
there was no brainstorming round; the calls made while building are recorded under
"Decisions".

## What it does

Three outputs, all per customer (one Threat Watcher account):

1. **Events to Sentinel** through the Azure Monitor Logs Ingestion API, into a custom table
   (`ThreatWatcherEvents_CL` by default).
2. **Indicators to Sentinel** through the Sentinel STIX objects upload API (preview).
3. **A TAXII 2.1 collection** served by the app, read-only, with token auth, for Sentinel's
   TAXII connector, OpenCTI and MISP to poll.

Every STIX object carries TLP:AMBER and passes a STIX 2.1 validator before it is stored or sent.

## Checked against vendor documentation (2026-11-29)

Microsoft Learn:

- STIX upload API (`/azure/sentinel/stix-objects-api`): `POST
https://api.ti.sentinel.azure.com/workspaces/{workspaceId}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview`,
  body `{ sourcesystem, stixobjects }`, `sourcesystem` must not be `Microsoft Sentinel`. Token
  from the client-credentials flow with scope `https://management.azure.com/.default`. The app
  needs **Microsoft Sentinel Contributor** on the workspace. Limits: 100 objects per request,
  100 requests per minute. A 200 response can still carry `{ errors: [{ recordIndex,
errorMessages }] }` for objects that failed validation. The page marks the API as preview.
  It names the previous upload indicators API as legacy; we do not use that one or Graph
  `tiIndicators`.
- Logs Ingestion API (`/azure/azure-monitor/logs/logs-ingestion-api-overview`): `POST
{endpoint}/dataCollectionRules/{dcrImmutableId}/streams/{streamName}?api-version=2023-01-01`,
  body is a JSON array matching the DCR stream declaration. Token audience
  `https://monitor.azure.com` (public cloud). The app needs **Monitoring Metrics Publisher**
  on the DCR. Limits: 1 MB per call, 64 KB per field value. The endpoint is the DCR's
  `logsIngestion` endpoint or a DCE, both of the form
  `<id>.<region>-1.ingest.monitor.azure.com`.
- Sentinel TAXII data connector (`/azure/sentinel/connect-threat-intelligence-taxii`): takes
  an API root URL, a collection ID, and an optional username and password. So the feed token
  must work as an HTTP Basic password, not only as a bearer token.

OASIS specifications (STIX 2.1 OS and TAXII 2.1 OS):

- TLP:AMBER marking definition: `marking-definition--f88d31f6-486f-44da-b317-01333bde0b82`,
  created `2017-01-20T00:00:00.000Z`, `definition_type: "tlp"`, `definition: { tlp: "amber" }`.
- Timestamps use `Z`, and `created` and `modified` need at least millisecond precision.
- SDO ids SHOULD be UUIDv4 (not MUST); a producer using UUIDv5 must not use the SCO namespace
  `00abedb4-aa42-466c-9c01-fed23315a9b7`. `domain-name`'s only ID contributing property is
  `value`.
- Indicator requires `pattern`, `pattern_type` and `valid_from`; `indicator_types` is optional
  (vocabulary: anomalous-activity, anonymization, benign, compromised, malicious-activity,
  attribution, unknown). Identity requires `name`; `identity_class` is optional.
- `based-on` links an indicator to `observed-data`, not to an SCO.
- TAXII: media type `application/taxii+json;version=2.1`; paths end in `/`; servers SHOULD
  implement HTTP Basic; an auth failure returns 401 or 404; `X-TAXII-Date-Added-First` and
  `-Last` headers on 200 responses from the objects, object, versions and manifest endpoints;
  filters `added_after`, `limit`, `next`, `match[id|type|version|spec_version]`, with
  `match[version]` defaulting to `last`.

## The STIX mapping

Objects in a customer's collection:

| Object                      | Id                                                               | Notes                                                           |
| --------------------------- | ---------------------------------------------------------------- | --------------------------------------------------------------- |
| TLP:AMBER marking           | the OASIS id                                                     | Copied verbatim. It is the marking, so it is not marked itself. |
| Producer identity           | `identity--` UUIDv5(project namespace, `producer`)               | `name: "Threat Watcher"`, `identity_class: "system"`.           |
| One indicator per lookalike | `indicator--` UUIDv5(project namespace, `<userId>:<sightingId>`) | See below.                                                      |

Indicator fields: `pattern: "[domain-name:value = '<lookalike>']"`, `pattern_type: "stix"`,
`pattern_version: "2.1"`, `valid_from` = the sighting's first-seen time, `indicator_types`
`malicious-activity` (severity high or critical, or a password form on the page) or else
`anomalous-activity`, `confidence` from severity (low 30, medium 50, high 70, critical 85),
`labels` (`lookalike-domain`, `severity-<s>`, plus `credential-form` and `mail-ready` when they
apply), `name`, a plain `description` (protected domain, case number, severity, what resolves),
`created_by_ref` = producer, `object_marking_refs` = [TLP:AMBER], `lang: "en"`.

Which lookalikes are included: state `open`, not `inactive`, not an RDAP defensive registration,
severity at or above the feed's minimum (default `medium`). A lookalike that leaves this set
(dismissed, ignored, gone from DNS, severity drop) gets a new version with `valid_until` = now,
so consumers that already hold it expire it. That version stays in the collection 30 days, then
it is pruned. If it comes back, a new version without `valid_until` replaces it.

Versions: the collection keeps the latest version of each object only (TAXII allows this). A
version changes only when the indicator's content changes (a fingerprint over every field
except `created` and `modified`), so a watch cycle that only refreshes `lastSeenAt` does not
create versions. `date_added` is when that version was stored; `added_after` and the push
cursor both use it.

## Sentinel events (Logs Ingestion)

One row per Threat Watcher event at or above the feed's minimum severity:
`TimeGenerated`, `EventId`, `Kind`, `Severity`, `ProtectedDomain`, `CaseNumber`, `Lookalike`,
`Details` (dynamic; the event payload, capped at 32 KB of JSON), `Tlp` (`TLP:AMBER`),
`SourceSystem` (`Threat Watcher`). The DCR stream declaration lives in
`app/data/sentinel/dcr-stream.json`, and a test fails if the row and the declaration drift.
Batches stay under 900 KB and 500 rows. The cursor (`at`, `_id`) advances only after a 2xx.
The first push sends the last 7 days.

## TAXII 2.1 server

Mounted at `/taxii2/`. One API root, `/taxii2/feed/`. A token sees one collection, its own.

| Path                                         | Returns                                               |
| -------------------------------------------- | ----------------------------------------------------- |
| `GET /taxii2/`                               | discovery (title, default, api_roots)                 |
| `GET /taxii2/feed/`                          | API root (title, versions, max_content_length)        |
| `GET /taxii2/feed/collections/`              | the caller's collection                               |
| `GET /taxii2/feed/collections/{id}/`         | that collection, `can_read: true`, `can_write: false` |
| `GET .../{id}/objects/`                      | envelope, filtered and paged                          |
| `GET .../{id}/objects/{object-id}/`          | envelope with that object                             |
| `GET .../{id}/objects/{object-id}/versions/` | `{ more, versions }`                                  |
| `GET .../{id}/manifest/`                     | `{ more, objects: [manifest records] }`               |

Auth: `Authorization: Bearer <token>` or HTTP Basic with the token as the password (any
username). No token, or a wrong one, is 401 with `WWW-Authenticate: Basic realm="Threat
Watcher TAXII"`. Another customer's collection id is 404, the same as an unknown one. POST and
DELETE answer 405 (the collection is read-only). An `Accept` header that names neither the
TAXII 2.1 media type, `application/taxii+json`, `application/json` nor `*/*` is 406. Responses
are `application/taxii+json;version=2.1`; errors use the TAXII error message shape. Paging:
`limit` defaults to 100, max 1000; `next` is an opaque cursor over (`date_added`, id). A token
is limited to 120 requests a minute and each IP to 300. A poll re-syncs the collection when the
last sync is over 5 minutes old, so a feed with no Sentinel push is still current.

Tokens: `twx_` + 32 random bytes in base64url, shown once on creation. The database keeps the
SHA-256 and the last 4 characters. Rotating replaces it; turning the feed off deletes it.

## Settings page

`/settings/feeds` (a new "Feeds" tab): the TAXII API root, collection id, token hint, buttons to
create, rotate or turn off the token, the minimum severity, the Sentinel connection form
(tenant id, client id, client secret, workspace id, ingestion endpoint, DCR immutable id,
stream name, two switches) and the last push status. The client secret is write-only: after
saving the page shows that one is stored, never the value. Creating a token and saving settings need a verified email; turning the feed off or removing the connection does not.

Input rules: tenant, client and workspace ids are GUIDs; the ingestion endpoint must be
`https://<host>.ingest.monitor.azure.com` with no path, port or credentials; the DCR id matches
`dcr-` and 32 hex characters; the stream name matches `Custom-[A-Za-z0-9_]{1,40}`. These rules
also stop the stored values from steering requests anywhere but Microsoft's hosts.

## Delivery job

Every 5 minutes, one feed at a time: sync the collection, then push events, then push
indicators (identity and indicators with `date_added` after the cursor; the marking definition
is the standard TLP id that Sentinel knows, and it is not in the upload API's supported types).
Token cache per (tenant, client, scope) until 5 minutes before expiry. A 429 or 5xx stops that
feed's run and keeps the cursor; 401, 403 and 404 store `lastError` and stop. Objects rejected
in a 200 `errors` list are logged by index and counted in `lastError`; the cursor still moves,
because resending the same object would fail again. Secrets and tokens are never logged.

## Decisions

- **UUIDv5 for SDO ids**, with a project namespace (not the SCO one). The spec says SHOULD v4;
  v5 keeps ids stable across rebuilds without a mapping table, and OpenCTI does the same.
- **No domain-name SCOs or relationships.** `based-on` targets observed-data, and the upload
  API supports neither SCOs nor observed-data. The indicator pattern carries the domain.
- **Client secret encrypted at rest** with AES-256-GCM, key from HKDF over `SESSION_PASSWORD`
  (info `tw-intel-secret-v1`), so no new env var. Rotating `SESSION_PASSWORD` makes stored
  secrets unreadable; the page then asks for the secret again. The f04 branch adds a similar
  helper at `app/src/lib/secret-box.js` (different path, no file conflict); after both merge,
  keep one and point the other's callers at it.
- **Mongoose 8.24.11**, pinned in `app/` and `backend/` in its own commit, the same as the f01,
  f04 and f07 branches: 8.24.4 had a high advisory (GHSA-gg4r-jv3p-qx3c and three others) on
  2026-11-29. The nodemailer moderate is left alone.
- **Unticked checkboxes are filled in before parsing.** zod 4 rejects a missing key with
  "expected nonoptional" even when its union allows `undefined`; `parseConfig` sets `""` first.
- **Public cloud only** (`login.microsoftonline.com`, `monitor.azure.com`,
  `api.ti.sentinel.azure.com`). Government and 21Vianet clouds can be added with a cloud field.
- **Delivery uses the built-in `fetch`** without a dispatcher: the hosts are fixed Microsoft
  hosts, not customer-supplied URLs, so the SSRF-pinned client in `http.js` is not needed.
- **Events and indicators share one minimum severity**, set on the feed.

## Verification

- The app's own validator (`stix-validate.js`) checks every object before it is stored and
  again before upload; tests build each object type and break each rule.
- Cross-check with the OASIS `stix2-validator` (strict types, all checks), run offline in a
  scratch virtualenv on a bundle of the marking, the producer, a live indicator and an expired
  punycode indicator: "STIX JSON: Valid". Its only warnings are code 103, "not a valid UUIDv4
  ID", which follows from the UUIDv5 decision above.
- Local preview (port 4290, in-memory MongoDB, a throwaway account): the Feeds page renders in
  the Ops Center look, the token shows once, and `curl -u sentinel:<token>` on the objects
  endpoint returned the indicator with the TAXII media type and date-added headers.

## What it cannot do

- Nothing here was sent to a real Sentinel workspace. Both clients were tested against stubs
  that follow the documented request and response shapes. The STIX upload API is in preview
  and can change.
- Sentinel's own TAXII client, OpenCTI and MISP were not pointed at a running server. The
  endpoints follow TAXII 2.1 and were exercised with `fetch` in tests.
- The customer must create the custom table, the DCR and the app registration, and assign the
  two roles. The page lists the steps; it does not create anything in their tenant.

## Files

New: `models/intelFeed.js`, `models/stixObject.js`,
`services/intel/{stix,stix-validate,feed-sync,feeds,secret-box,entra-token,ms-http,sentinel-config,logs-ingestion,sentinel-stix,job}.js`,
`routes/taxii.js`, `routes/feeds.js`, `views/settings/feeds.ejs`, `data/sentinel/dcr-stream.json`,
tests for each. Shared edits (one or two lines each): `app.js` (mount `/taxii2` before
`readSession`, `/settings/feeds` before `/settings`), `server.js` (start and stop the job),
`models/index.js` (two models), `services/account.js` (`ownedModels` gains both),
`views/settings/_nav.ejs` (a Feeds tab), and `app/package.json`, `backend/package.json`,
`package-lock.json` (mongoose pin).
