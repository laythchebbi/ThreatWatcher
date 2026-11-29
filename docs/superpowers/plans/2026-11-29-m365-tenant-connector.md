# Microsoft 365 tenant connector — plan

Spec: `docs/superpowers/specs/2026-11-29-m365-tenant-connector-design.md`. TDD throughout:
each task writes its test first, watches it fail, then builds.

1. **Config and models.** `M365_CLIENT_ID` / `M365_CLIENT_SECRET` (optional, both or neither) in
   `config.js`. `models/tenantLink.js` (userId unique, tenantId unique, status, checks, sealed
   token, nextCheckAt) and `models/tenantFinding.js` (userId, kind, key, severity, detail,
   baseline, firstSeenAt, lastSeenAt, resolvedAt; unique userId+key). Register both in
   `models/index.js` and in `ownedModels()` so account deletion removes them.
   Test: `tests/tenant-models.test.js`.
2. **Pure checks.** `services/tenant/checks.js`: `assessGrants`, `assessSignIns`,
   `assessConditionalAccess`. Test: `tests/tenant-checks.test.js` with Learn-shaped fixtures.
3. **Graph client.** `services/tenant/graph.js`: client-credentials token, sealed cache, GET with
   `@odata.nextLink` paging restricted to `https://graph.microsoft.com/`, `GraphError` with
   status and code, licence error detection. Injected `fetch`. Test: `tests/tenant-graph.test.js`.
4. **Consent.** `services/tenant/consent.js`: consent URL, state create and verify (15 minutes,
   one use, timing-safe), callback parsing (GUID tenant, error first). Test in
   `tests/tenant-consent.test.js`.
5. **Run.** `services/tenant/run.js`: fetch, assess, upsert findings, resolve vanished ones,
   per-check status (`ok`, `needs_p1`, `error`), sign-in watermark, prune old sign-ins, token
   failure marks the link `consent_missing`. Test: `tests/tenant-run.test.js` with a stub Graph.
6. **Routes and view.** `routes/tenant.js` at `/tenant`: page, connect, callback, check now,
   disconnect. `views/tenant.ejs` in the Ops Center look. Nav entry. Test:
   `tests/tenant-routes.test.js` through the real app with the Graph stub injected.
7. **Scheduler.** `services/tenant/scheduler.js`, started from `server.js` when configured.
   Test: `tests/tenant-scheduler.test.js`.
8. **Gates.** lint, typecheck, test, audit (mongoose 8.24.11 pin as the sibling sessions did).
