# Microsoft 365 tenant connector (feature 27) — design

Date: 2026-11-29. Branch `claude/f27-m365-tenant-8e3850`, cut from `features-base`.
Row 27 of `2026-11-29-feature-research.md`: consent phishing and device-code phishing, read-only,
customer consent. The owner approved the row as written, so this spec records the calls made
while building it.

## What it does

A customer connects their Microsoft 365 tenant by granting admin consent to Threat Watcher's
multi-tenant app registration. Every 6 hours (and on **Check now**) the app reads the tenant
with Microsoft Graph and records findings for three checks:

1. **Risky app grants.** Delegated grants (`oauth2PermissionGrants`) and application permissions
   on Microsoft Graph (`appRoleAssignedTo` on the Graph service principal), grouped per client app.
   An app is flagged when it holds a high-privilege permission, or when its publisher is
   unverified and it is not a Microsoft or in-house app.
2. **Device-code sign-ins.** Sign-ins whose `authenticationProtocol` is `deviceCode`.
3. **Missing Conditional Access block.** No enabled policy that blocks the device code flow for
   all users and all resources.

Only findings are stored (one row per app, per sign-in, per CA gap), never the raw Graph
responses. **Disconnect** deletes the cached token, the connection and every finding. The page
also tells the customer to delete the enterprise app in their tenant, because only they can
revoke the consent.

## Facts checked on Microsoft Learn (2026-11-29)

| Call                     | Endpoint                                                                                                                                    | Least-privileged application permission                    | Licence                 |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | ----------------------- |
| Delegated grants         | `GET /v1.0/oauth2PermissionGrants`                                                                                                          | Directory.Read.All                                         | any                     |
| Graph's app roles        | `GET /v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?$select=id,appRoles`                                             | Application.Read.All (Directory.Read.All also listed)      | any                     |
| App permissions on Graph | `GET /v1.0/servicePrincipals/{id}/appRoleAssignedTo`                                                                                        | Application.Read.All (Directory.Read.All listed as higher) | any                     |
| Client app details       | `GET /v1.0/servicePrincipals/{id}?$select=...verifiedPublisher,appOwnerOrganizationId`                                                      | Application.Read.All                                       | any                     |
| Sign-ins                 | `GET /beta/auditLogs/signIns`                                                                                                               | AuditLog.Read.All                                          | Entra ID P1 or P2       |
| CA policies              | `GET /v1.0/identity/conditionalAccess/policies`                                                                                             | Policy.Read.All                                            | P1 (Conditional Access) |
| Consent                  | `https://login.microsoftonline.com/organizations/v2.0/adminconsent?client_id&scope=https://graph.microsoft.com/.default&redirect_uri&state` | n/a                                                        | n/a                     |
| Token                    | `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, `grant_type=client_credentials`                                        | n/a                                                        | n/a                     |

The app registration therefore asks for three application permissions, all read-only:
**Directory.Read.All, AuditLog.Read.All, Policy.Read.All**. Directory.Read.All is required for
`oauth2PermissionGrants` (no narrower permission is listed) and already covers the service
principal reads, so Application.Read.All is not added. Microsoft's troubleshooting page for
"Neither tenant is B2C or tenant doesn't have premium license" says sign-in reads can fail
intermittently with AuditLog.Read.All alone and asks for Directory.Read.All too, which we have.

Other checked points:

- `authenticationProtocol` (values include `deviceCode`) exists on the **beta** signIn resource
  only; the v1.0 resource does not list it. Beta "is subject to change" and Microsoft does not
  support it in production. We use beta for this one call and say so on the page.
- The beta docs do not mark `authenticationProtocol` as filterable. The client first asks for
  `createdDateTime ge X and authenticationProtocol eq 'deviceCode'`; if Graph answers 400 it
  falls back to the time filter alone and filters locally, capped at 10 pages of 1,000.
  Either way the local filter runs, so a server that ignores the clause cannot add false hits.
- Without a filter on `signInEventTypes`, only interactive sign-ins come back (beta note). The
  device-code sign-in itself is interactive, which is what we want.
- Sign-in logs are kept 7 days on Free and 30 days on P1/P2, and API access needs P1 or P2.
  The first run looks back 7 days; later runs read from the previous check.
- The CA condition is `conditions.authenticationFlows.transferMethods` with value
  `deviceCodeFlow` (a flags enum, so the string can hold several comma-separated values),
  present in v1.0. Microsoft recommends blocking device code flow wherever possible.
- Admin consent callbacks: success returns `admin_consent=True&tenant=...&state=...`. Microsoft
  notes that error callbacks also carry `admin_consent=True`, so we check `error` first, match
  `state`, and never treat the callback's `tenant` as proof. Proof is a client-credentials token
  for that tenant, which only succeeds once the service principal exists there.
- Microsoft first-party apps have `appOwnerOrganizationId` `f8cdef31-a31e-4b4a-93e4-5f571e91255a`.

## Calls made here (not in the row)

- **Licence errors are a status, not a failure.** A sign-in read that fails with 403 and the
  text "premium license" (the message Microsoft's troubleshooting page quotes) marks that check
  `needs_p1`; the other checks still run. Learn does not give the error code, so the match is on
  the text, and any other 403 on sign-ins is reported as "needs P1 or AuditLog.Read.All". The exact error code for CA reads on a
  tenant without P1 is **not verified**; any 403 on that call is shown as "needs P1 or
  Policy.Read.All".
- **"New" grants.** `oauth2PermissionGrant` has no creation date. The first run records what is
  already there as the baseline (shown, but not marked new); a grant first seen on a later run
  is marked new. App role assignments carry `createdDateTime`, shown as "granted".
- **High privilege.** A fixed list in `services/tenant/checks.js`: mail, files, sites, chat and
  directory write scopes, role and app management, EWS `full_access_as_user`, plus any scope
  ending `.ReadWrite.All`. Role management, app role assignment, application write, directory
  write and `full_access_as_user` are critical.
- **Severity.** Critical scope from an unverified external publisher: critical. High scope,
  unverified: high. High scope, verified publisher: medium. In-house app (owner tenant is the
  customer's): medium, only for critical scopes. Unverified external app with no high scope:
  low. Microsoft apps and Threat Watcher's own app are skipped.
- **Device-code sign-ins:** high when it succeeded, low when it failed. Stored per sign-in:
  sign-in id, time, UPN, app, resource, IP, country, error code, CA status. That is personal
  data the customer needs for triage; it goes with Disconnect and with account deletion.
  At most 200 new sign-in findings per run; sign-in findings older than 90 days are pruned.
- **CA:** an enabled block policy that targets all users and all resources resolves the finding.
  Report-only or narrower policies leave a medium finding; none at all is high.
- **Connect is a link, not a form.** helmet's default CSP has `form-action 'self'`, and Chrome
  applies it to the redirect after a form POST, so a POST that redirects to
  login.microsoftonline.com would be blocked. `GET /tenant/connect` sets the state in the
  session and redirects; a forged visit only starts a consent the visitor must finish as admin.
- **One tenant, one account.** A tenant already linked to another account is refused.
- **Token storage.** The client-credentials access token (one hour, no refresh token) is cached
  sealed with iron-session's `sealData` under `SESSION_PASSWORD`. The app's own client secret
  stays in the environment (`M365_CLIENT_ID`, `M365_CLIENT_SECRET`); without them the page says
  the connector is not set up on this server.
- **Placement.** New files only, except one line each in `app.js` (mount), `nav.js` (entry),
  `models/index.js` (two models), `services/account.js` (delete with the account), `server.js`
  (scheduler), and two optional keys in `config.js`. f04 adds `models/m365Connection.js` for
  a customer-supplied client secret; this feature uses Threat Watcher's own multi-tenant app,
  so it keeps its own `TenantLink` model. The owner may merge the two later.

## Not verified

- No call was made against a real tenant; every Graph response in the tests is a stub shaped
  on the Learn examples.
- Whether `authenticationProtocol eq 'deviceCode'` filters server-side on beta (fallback built).
- The error body Graph returns for sign-in and CA reads on a tenant without P1 (matched on the
  "premium license" text for sign-ins; any 403 for CA).
