# Scheduled reports — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-scheduled-reports-design.md`. TDD for each task:
failing test first, then the code, then lint, typecheck and the test file.

1. **Dependencies.** mongoose 8.24.11 (audit), pdfkit 0.20.2, wawoff2 2.0.1, exact pins.
2. **Models.** `models/postureSnapshot.js`, `models/actionLog.js`, `User.reports` fields;
   register both in `models/index.js`; add both to `ownedModels()` in `services/account.js`.
   Test: account deletion removes them.
3. **Periods** (`services/reports/periods.js`): last complete month or quarter in a time zone,
   zoned midnight boundaries across DST, period keys, due check at 08:00 local.
4. **i18n** (`services/reports/i18n.js`): strings in English and Quebec French, number, date,
   duration and percent formatting. Test: no dash characters, every key in both languages.
5. **Posture history** (`services/reports/posture-history.js`): snapshot copier and the trend
   query. Test: idempotent, start and end grades.
6. **Action log**: `lib/action-log.js`, called from the two transition routes in
   `routes/domains.js`. Test: dismiss and reopen write rows.
7. **Report data** (`services/reports/data.js`, `takedowns.js`): `buildReport()`. Tests:
   counts, detection statistics, period edges, other users' rows excluded, shareable edition
   has no leak data and never queries mentions.
8. **CSV** (`services/reports/csv.js`). Tests: separators per language, BOM, formula
   injection, shareable has no leak rows.
9. **PDF** (`services/reports/pdf.js`, `fonts.js`). Tests: valid PDF, embedded subset fonts
   are the three vendored families only, page footer count. Manual: `pdffonts`, `pdftoppm`
   pages read by eye in both languages and both editions.
10. **Delivery and schedule** (`services/reports/deliver.js`, `scheduler.js`; mail template;
    `attachments` in the mailer type; start and stop in `server.js`). Tests: due user gets one
    email with three attachments, second tick sends nothing, failure restores `lastPeriod`,
    unverified or off users get nothing.
11. **Settings tab** (`routes/reports.js` at `/settings/reports`, `views/settings/reports.ejs`,
    one entry in `_nav.ejs`). Tests: auth, save and validation, enabling sets `lastPeriod`,
    downloads with the right content type, guard tests still pass.
12. **Gates**: lint, typecheck, test, audit; commit with explicit paths.
