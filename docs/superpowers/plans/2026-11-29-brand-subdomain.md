# Brand as a subdomain (feature #16) — plan

Spec: `docs/superpowers/specs/2026-11-29-brand-subdomain-design.md`. TDD, one commit per task.

1. **Dependencies.** Pin mongoose 8.24.11 (same commit as the f01 branch, for the audit gate).
   Add `tldts` and `tldts-core` 7.5.2, exact.
2. **Detection, pure.** `app/tests/brand-subdomain.test.js` first, against the fixture
   `app/tests/fixtures/crtsh-brand-subdomain.json` run through `certCandidates`. Then
   `app/src/services/watch/brand-subdomain.js`: `brandForms`, `splitHost`, `isSaasTenant`,
   `scoreWords`, `findBrandSubdomains(names, { brandTerms, ownDomains })`.
3. **Sightings and events, pure.** Tests for `applyBrandSubdomains({ upserts, events,
previous, found, baseline })`: field attached, one event on first attach, severity table,
   resolve bump, ignored/dismissed rules, no repeat. Add `Sighting.brandSubdomain` (schema
   field only).
4. **Cycle.** `app/tests/cycle-brand-subdomain.test.js` with mongodb-memory-server and a
   stub fetch serving the fixture: sighting stored with `brandSubdomain`, one
   `brand_subdomain` event, SaaS tenant and own-domain hosts absent, wildcard parent does
   not drop the host. Then the hook in `cycle.js` (owner's domains query, drop tenants from
   `certs`, wildcard exemption, `applyBrandSubdomains` before persist).
5. **View.** Event label in `lib/view-helpers.js`, chip in `views/domain.ejs`.
6. **Gates.** `npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high/critical).
