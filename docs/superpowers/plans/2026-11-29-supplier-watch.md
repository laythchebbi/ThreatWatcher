# Supplier lookalike watch — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-supplier-watch-design.md`. Branch
`claude/f08-supplier-3dcfe2`, cut from `features-base`. TDD: each task writes the failing
test first.

## Task 1: Schema and own-domain exclusions

- Modify `models/domain.js` (`kind`, `supplierName`), `models/event.js` (`audience`,
  `financeAlert`), `models/user.js` (`financeContact`).
- Modify `services/targets.js`: `ensureTargets` skips suppliers.
- Modify `services/watch/cycle.js`: no posture, no leaks for suppliers; events get
  `audience: "finance"`.
- Modify `routes/domains.js`: list and limit count own domains only; the domain page passes
  `isSupplier` and Suppliers crumbs. `views/domain.ejs`: supplier label, no posture, no
  leak settings.
- Modify `routes/dashboard.js`: own domains only.
- Tests: `tests/supplier-domains.test.js` (targets, lists, dashboard, domain page),
  `tests/supplier-cycle.test.js` (cycle with stubs: no posture, no leaks, audience set).

## Task 2: Suppliers page and finance contact

- Create `services/suppliers/index.js` (`MAX_SUPPLIERS`, `addSupplier`, `setFinanceContact`),
  `routes/suppliers.js` (`/suppliers`, `/settings/finance`), `views/suppliers.ejs`,
  `views/settings/finance.ejs`.
- Modify `app.js` (mount), `nav.js` (Suppliers entry), `views/settings/_nav.ejs` (tab).
- Tests: `tests/suppliers-routes.test.js`.

## Task 3: Alert job and mail

- Create `services/suppliers/mail.js` (`supplierAlert`, `financeContactNotice`, `defang`),
  `services/suppliers/alerts.js` (`createSupplierAlertJob`, `tick`).
- Modify `server.js` (start and stop the job).
- Tests: `tests/supplier-alerts.test.js` (skip rules, grouping, held without contact,
  failure and retry, never touches own events), `tests/supplier-mail.test.js`.

## Task 4: Gates

`npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high or critical; pin
mongoose 8.24.11 as the f01 session did if the high advisory is still open).
