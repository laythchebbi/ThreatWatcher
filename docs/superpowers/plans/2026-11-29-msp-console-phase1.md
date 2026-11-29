# MSP console, phase 1 — plan

Spec: `docs/superpowers/specs/2026-11-29-msp-console-design.md`. Branch
`claude/f25-msp-console-576e0d`. TDD for every task; gates after each task:
`npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`.

Shared files this plan touches, kept to a few lines each: `app/src/app.js` (mount two
things), `app/src/models/index.js` (one line), `app/src/models/user.js` (four fields),
`app/src/nav.js` (one entry), `app/src/services/auth.js` (workspace guard in login and
reset), `app/src/services/account.js` (export `ownedModels`), `app/src/lib/mailer.js`
(drop `.invalid`), `app/src/views/layout.ejs` and `partials/sidebar.ejs` (brand and the
client banner), `package.json` files and the lockfile (mongoose pin).

## Task 0 — audit gate

Pin mongoose 8.24.11 in `app/` and `backend/` like f01/f07; clean install; audit 0 high.

## Task 1 — models

- `models/msp.js`: `Organization`, `Membership`, `MspInvite`, `MspDomainLog`; export all,
  plus `ROLES`. `models/index.js` spreads it.
- `User`: `kind` (`person`|`workspace`, default `person`), `mspId`, `clientName`, `clientRef`.
- Tests: defaults, unique `(orgId, userId)`, role enum.

## Task 2 — services/msp.js

- `can(role, action)` table from spec §3.
- `createOrg(person, name)`: verified person, not already a member; owner membership.
- `createClient(org, {clientName, clientRef})`: workspace user, `.invalid` email, `"!workspace"`
  hash, `emailVerifiedAt` set.
- `clientsFor(membership)`: respects `clientIds`.
- `removeClient(org, workspace)`: logs each domain to `MspDomainLog`, deletes rows in every
  `account.ownedModels()` collection and the workspace; clears it from members' `clientIds`.
- `createInvite`, `acceptInvite(token, person)`, `revokeInvite`; `setRole`, `removeMember`
  with the last-owner guard; admins cannot mint or grant `owner`.
- Tests for each, including cross-org ids refused.

## Task 3 — acting as a client

- `middleware/msp.js` `mspContext`: loads the person's membership; if `session.actingAs`,
  validates and swaps `req.user`; sets `req.actor`, `req.msp`, `res.locals.msp`/`brand`.
  Guards: `/settings` 403 while acting (except the email-confirm link), viewer non-GET 403,
  domain add/delete below admin 403, logs a domain removal after a successful delete, sole
  owner's account delete refused.
- `services/auth.js`: `login` and `startReset` ignore workspaces.
- `lib/mailer.js`: drops `.invalid` recipients.
- Tests: swap works, revoked membership falls back, each guard, login refused.

## Task 4 — console routes and views

`routes/msp.js` under `/msp`: create org, clients (list, add, open, remove with typed name),
members (list, role, remove), invites (create link shown once, revoke, accept page), branding.
Views in `views/msp/`. Nav entry "MSP console". Sidebar shows the client and "Back to console".
Tests through the real app.

## Task 5 — billing

`services/msp-billing.js`: `domainsNow`, `peakInMonth(month)` from `Domain.createdAt` and
`MspDomainLog`. Console column and `GET /msp/billing.csv?month=YYYY-MM` (owner/admin).
Tests: a domain added mid-month, one removed mid-month, one removed before the month.

## Task 6 — white-label

`lib/brand.js`: validate name (2–40), accent (hex, AA against `--tw-bg-1`, 3:1 on `--tw-bg-0`,
`--tw-accent-fg` 4.5:1 on it), support email. Layout title and sidebar wordmark use the brand;
an inline `:root` override sets the accent tokens. Tests: bad accent refused; brand shows in
console and inside a client; a person outside any MSP sees the default.

## Task 7 — PSA builders

`services/psa/{ticket,connectwise,autotask,halopsa,index}.js`: pure request builders and
result parsers, from spec §10. Tests compare against the documented shapes; no network.

## Task 8 — docs and gates

README section, spec status, final gates, commit with explicit paths.
