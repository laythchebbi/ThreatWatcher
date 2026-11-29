# MSP console — design (feature #25)

Date: 2026-11-29. Branch `claude/f25-msp-console-576e0d`, cut from `features-base`.
Row 25 of `2026-11-29-feature-research.md`: many client organisations under one MSP account,
roles, white-label branding, PSA tickets for ConnectWise, Autotask and HaloPSA, per-domain
billing counts. Size L. The v2 design (`2026-10-30-threat-watcher-v2-design.md` §2 and §4)
lists organisations, teams and roles as non-goals; this spec is the change to that.

## 1. Problem

An MSP looks after 10 to 200 small companies. Today one Threat Watcher account is one person
and owns everything it watches: every `Domain`, `Sighting`, `Event` and `Mention` row carries a
`userId`, and every route, the watch cycle and `account.ownedModels()` filter on it. Thirty
feature branches are being built on the same base at the same time, all keyed on `userId`.
An MSP today would need one sign-in per client and could not share the work with staff.

## 2. Tenancy model

### Options

A. **Client workspace is an owning account (chosen).** Each client of an MSP is a `User`
document with `kind: "workspace"`: it owns its rows through the same `userId` field as a
person does, but nobody can sign in to it. MSP staff sign in as themselves, open a client from
the console, and a middleware swaps `req.user` to that workspace for the request
(`req.actor` keeps the real person). Every existing page, the watch cycle, and every feature
branch that filters on `userId` then work per client with no change.

B. Organisation id on every row. Add `orgId` to `Domain`, `Sighting`, `Event`, `Mention`
and every future collection, give each existing person a one-member organisation, and move
every query to `orgId`. Cleaner names, but it rewrites every route and conflicts with all
thirty parallel branches.

A is additive and leaves per-user mode exactly as it is. Its cost is a naming oddity
(`userId` now means "owning account") and a few places that must know a workspace is not a
person: sign-in, password reset, the settings pages, and anything that emails `user.email`.

### Shape

New collections:

- `organizations`: one per MSP. `name`, `branding` (§5), `psa` (§6, phase 2),
  `createdBy`.
- `memberships`: `orgId`, `userId` (a person), `role` (§3), `clientIds` (empty means every
  client; otherwise the only workspaces this member may open). Unique on `(orgId, userId)`.
- `msp_invites`: `orgId`, `role`, `clientIds`, `tokenHash`, `expiresAt` (7 days),
  `createdBy`, `acceptedBy`, `acceptedAt`. Single use.

New fields on `User` (added, none renamed):

- `kind`: `"person"` (default) or `"workspace"`.
- `mspId`: the organisation a workspace belongs to.
- `clientName`: the client's display name.
- `clientRef`: optional free-text reference (the client's id in the MSP's PSA or billing).

A workspace gets `email: ws-<random>@workspace.invalid` (`.invalid` is reserved by RFC 2606
and never resolves) and a `passwordHash` that no password matches (`"!workspace"`, which
`verifyPassword` rejects as malformed). Sign-in and password reset refuse `kind: "workspace"`
outright, so the guard does not rest on the hash alone.

### Acting as a client

`session.actingAs` holds a workspace id. `middleware/msp.js` runs right after `readSession`:
if `actingAs` is set, it loads the workspace and the actor's membership in its MSP and checks
the role and `clientIds`. On success `req.actor = person`, `req.user = workspace`,
`req.msp = { org, membership }`, `res.locals.msp` for the views. On any failure (membership
removed, client deleted, client restricted) it clears `actingAs` and carries on as the person.
Membership is checked on every request, so removing a member takes effect at once.

While acting as a workspace:

- `/settings/*` answers 403 (they edit the person's sign-in, not the client's), except
  read-only pages a later feature adds under an allow-list.
- Non-GET requests are refused for `viewer`. `POST /domains` and `POST /domains/:id/delete`
  are refused below `admin` (adding a domain changes the bill).
- The sidebar shows the client name and a "Back to console" link.

### Migration of existing data

Nothing moves. Existing accounts default to `kind: "person"` and behave as today. A person
becomes an MSP owner by creating an organisation; their own domains stay personal. Moving a
personal domain (and its rows in every `ownedModels()` collection) into a client is phase 2.
No backfill script is needed: `kind` defaults to `"person"` on read.

## 3. Roles

MSP-level, per membership:

| Role      | Console                               | Inside a client                           |
| --------- | ------------------------------------- | ----------------------------------------- |
| `owner`   | everything, branding, members, delete | everything                                |
| `admin`   | add/remove clients, invite non-owners | everything, including add/remove domain   |
| `analyst` | see the client list                   | triage, terms, scan; no domain add/remove |
| `viewer`  | see the client list                   | read only                                 |

`clientIds` narrows any non-owner to some clients; a client's own staff are `viewer`s
restricted to their one client. At least one owner always remains (the last owner cannot
leave or be demoted).

## 4. Billing counts

`services/msp-billing.js` returns, per client, the number of watched domains now, and for a
month the peak number of domains watched on any day of that month, computed from `Domain`
`createdAt` and a new `msp_domain_log` of removals (domain id, client, `removedAt`). The console
shows the current count per client and the total; `GET /msp/billing.csv?month=YYYY-MM` gives
`client,clientRef,domains_now,peak_domains_in_month`. No prices anywhere.

## 5. White-label

`organization.branding`: `productName` (default "Threat Watcher", 2 to 40 characters),
`accent` (hex `#rrggbb`, refused if it fails WCAG AA on the panel colour, reusing the
contrast maths of `tests/contrast.test.js`), `supportEmail`. While acting as one of its
clients, and in the console, the page title, sidebar wordmark and the accent token use the
MSP's values. A logo upload is phase 2 (it needs file storage and an image check). Emails and
reports carrying the brand are phase 2 (they depend on #6 scheduled reports and Plan 3 alerts).

## 6. PSA tickets

Verified against each vendor's own documentation on 2026-11-29; see §9.

`services/psa/{connectwise,autotask,halopsa}.js` each export `buildTicket(event, sighting,
client, config)` returning `{ method, url, headers, body }`, plus `parseResult(status, body)`.
They are pure and are tested against recorded request shapes. Sending goes through the
SSRF-guarded `safePost` and delivery job from Plan 2 Task 5 (`account-connectors`), which is
not on this base, so the sender and the "send test ticket" button are phase 2.

## 7. Phases

- **Phase 1 (this branch).** Organisations, memberships, invite links (the owner copies the
  link; no email is sent), client workspaces, acting as a client with role guards, the
  console (`/msp`: clients with open-sighting and domain counts, members, invites, branding
  name/accent/support email), billing counts with CSV, PSA ticket builders verified and
  stubbed. Additive only.
- **Phase 2.** PSA sender, per-client PSA company mapping and "send test" (after
  `account-connectors` merges); move a personal domain into a client; logo upload; branded
  email; invites by email.
- **Phase 3.** Client portal on the MSP's own host name, branded scheduled reports (#6),
  per-client alert routing, SSO for MSP staff.

## 8. Out of scope

Payment, invoicing or prices; nested MSPs (an MSP of MSPs); a client that belongs to two MSPs.

## 9. Decisions

The owner answered on 2026-11-29, before any product code:

| Question      | Decision                                                                  |
| ------------- | ------------------------------------------------------------------------- |
| Tenancy       | Client = no-login owning account (option A, §2)                           |
| Existing data | Nothing moves; "move a domain into a client" is phase 2                   |
| Roles         | owner / admin / analyst / viewer, each optionally limited to some clients |
| Phase 1       | Core, branding (name, accent, support email), PSA builders; no live send  |

Calls made in the build, not put to the owner:

- One organisation per person in phase 1 (a person cannot belong to two MSPs).
- A person who is the only owner of an MSP with clients cannot delete their account; they get
  a notice to hand over ownership or remove the clients first. Otherwise the clients would keep
  being watched with nobody able to reach them.
- `GET /msp` leaves any client the person was inside; the console is home.
- A client's domain limit is `MAX_DOMAINS_PER_ACCOUNT`, as for a person.
- The mailer drops any recipient under `.invalid`, so no feature can mail a workspace address.
- Mongoose is pinned to 8.24.11 (GHSA-gg4r-jv3p-qx3c), the same pin as the f01 and f07
  branches, so the audit gate passes and the lockfiles merge.

## 10. PSA sources (checked 2026-11-29, docs only, no call to any vendor)

**Autotask** (all from `autotask.net/help/DeveloperHelp/Content/APIs/REST/`):

- Zone: `GET https://webservices.autotask.net/atservicesrest/v1.0/zoneInformation?user=<api user>`,
  no auth; response `url` is the REST base (`REST_ZoneInformation.htm`).
- Headers `ApiIntegrationCode`, `UserName`, `Secret`, `Content-Type: application/json`
  (`REST_Using_Postman.htm`; `REST_Security_Auth.htm` spells the casing differently, and
  header names are case-insensitive).
- `POST {base}v1.0/Tickets`; required `companyID`, `title`, `status`, `priority`, and
  `dueDateTime` unless the category sets a default; `queueID` depends on the category;
  `title` max 255, `description` max 8000 plain text; success is 200 `{"itemId": n}`
  (`Entities/TicketsEntity.htm`, `API_Calls/REST_Creating_Resources_POST.htm`).
- Picklist values (status, priority, queue) differ per instance:
  `GET {base}v1.0/Tickets/entityInformation/fields` (`API_Calls/REST_EntityInformationCall.htm`).
- 10,000 requests an hour per database; 3 threads per endpoint, then 429; errors
  `{"errors": [...]}` (`General_Topics/REST_Thresholds_Limits.htm`, `APIs/General/ThreadLimiting.htm`).

**HaloPSA** (from `halo.haloservicedesk.com/apidoc/...`, Halo's own instance):

- Token: `POST https://<host>/auth/token`, form `grant_type=client_credentials`, `client_id`,
  `client_secret`, `scope`; hosted instances add `?tenant=<id>`; `token_type: Bearer`,
  `expires_in: 3600`, no refresh token (`apidoc/authentication/client`, `apidoc/authorisation`,
  `auth/.well-known/openid-configuration`). The docs say to use scope `all` if unsure.
- `POST https://<host>/api/Tickets` with a JSON **array** of tickets; `summary` and `details`
  are the documented fields; 201 with the first ticket object (`apidoc/resources/tickets`).
- 700 requests per 300 s per tenant, then 429 (`apidoc/info`).

**ConnectWise PSA**: the API reference on developer.connectwise.com is behind a partner login,
so only the cloud host names (`api-na`, `api-eu`, `api-aus.myconnectwise.net`) and the API
member keys come from a public ConnectWise page. The rest is from two open-source clients
(christaylorcodes/ConnectWiseManageAPI, HealthITAU/pyconnectwise), so it is **unverified**:
`Authorization: Basic base64("<company>+<public key>:<private key>")`, a `clientId` header,
codebase from `GET https://<host>/login/companyinfo/<company>`,
`POST https://<host>/<codebase>apis/3.0/service/tickets` with `summary` (max 100),
`initialDescription`, `company: {id}`, `board: {id}`, `priority: {id}`, `severity`
Low/Medium/High.

**Not verified, to settle in phase 2 against a test instance:** the ConnectWise items above;
whether Halo needs `client_id`, `tickettype_id` or a site on a new ticket; the least Halo scope
that can create tickets (`edit:tickets` is listed, but no page maps scopes to endpoints);
Halo's error body.

## 11. Notes for the other feature branches (merge order)

- Anything keyed on `userId` works per client with no change, because inside a client
  `req.user` is the client workspace. Use `req.actor` only for "who did this" (audit logs).
- Add new owned collections to `account.ownedModels()`: removing a client deletes through
  that list, as account deletion does.
- Any new route that adds or removes a protected domain outside `POST /domains` and
  `POST /domains/:id/delete` (for example a bulk import) must also be refused below `admin`
  inside a client; add its path to `DOMAIN_ADD` / `DOMAIN_DELETE` in `middleware/msp.js`.
- Mail to `user.email` for a client goes nowhere (`.invalid` is dropped by the mailer).
  Per-client alert recipients are phase 3.
- `/settings/*` answers 403 inside a client; a settings page meant for client-level data
  (for example connectors per client) needs an allow-list entry in `middleware/msp.js`.

## 12. Status

Phase 1 built on 2026-11-29 (plan `docs/superpowers/plans/2026-11-29-msp-console-phase1.md`).
Not booted against a live MongoDB or a browser; tested through the app with
mongodb-memory-server. No PSA vendor endpoint was called.
