# Own-domain integrity watch — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-own-domain-integrity-design.md`. Branch
`claude/f02-own-domain-f2291f`, cut from `features-base`. TDD for every task: the test
file first, watch it fail, then the code. Gates after each task: lint, typecheck, the
task's test file.

All new code lives in `app/src/services/watch/integrity/`:

| File             | Exports                                                                     |
| ---------------- | --------------------------------------------------------------------------- |
| `base.js`        | `registrableBase(host)`                                                     |
| `rdap.js`        | `fetchDomainRdap(name)` → `{ status: "found"/"missing"/"error", facts }`    |
| `registrable.js` | `checkRegistrable(name)` → `"free"/"registered"/"unknown"` + facts          |
| `dnscheck.js`    | `liveNs`, `lameServers`, `chainHosts`                                       |
| `caa.js`         | `relevantCaa`, `caaAllows`, `issuerCaaDomains`, `unauthorizedCerts`         |
| `diff.js`        | `integrityEvents(prev, next, opts)` (pure)                                  |
| `index.js`       | `runIntegrity(domain, deps)` (I/O, writes retired entries), `retiredEvents` |

## Tasks

1. **Base and RDAP parse.** `base.test` / `integrity-rdap.test`: `mail.acme.co.uk` →
   `acme.co.uk`, `x.y.example.com` → `example.com`; RDAP fixture parse (expiry,
   statuses, registrar, ns, `delegationSigned`); 404 → `missing`; 500 and throw → `error`.
2. **Registrable.** RDAP missing + NS `ENOTFOUND` → free; missing + NS answer → unknown;
   found → registered with registrar and registration date; error → unknown.
3. **DNS checks.** Stub resolver: NS list, SPF chain with include and redirect (lookup
   cap, loop guard), MX, CNAME of the three names; lame: host without an address,
   timeout, SOA answer ok, private address skipped.
4. **CAA.** Climb to the first set; `issuewild` for wildcards; `;` forbids; issuer table
   for crt.sh DNs; Cert Spotter `caa_domains` wins; unknown issuer is not judged; only
   certs newer than `since` and not yet alerted.
5. **Pure diff.** One test per event kind, plus: no change kinds on the first run, state
   kinds tagged baseline, expiry stage only fires when it worsens and resets after a
   renewal, failed lookups keep the previous value.
6. **runIntegrity + cycle.** mongodb-memory-server: `runCycle` with stubs inserts the
   integrity events, stores `Domain.integrity`, updates retired entries in place; a step
   failure leaves the rest of the cycle running. `certs.js` asks Cert Spotter for
   `issuer.caa_domains` and keeps them on the row.
7. **Routes and UI.** `integrity-routes.test`: add, duplicate, limit, invalid and remove
   a retired domain; set the expiry window; the domain page renders the panel, the
   retired list and own-domain events with subject and detail. Agency-word and contrast
   guard tests stay green.
8. **Gates.** `npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high or
   critical). Commit with explicit paths.

## Shared files touched (merge order notes)

`models/domain.js` (three new fields), `services/watch/cycle.js` (one require, one step "5c"),
`services/watch/certs.js` (one expand parameter, one row field), `lib/view-helpers.js` (labels
spread in), `views/domain.ejs` (two include lines, the Watch settings `<details>` also opens on an
integrity notice), `views/partials/event-subject.ejs` (one `subject` branch), `app.js` (one mount
line), `tests/cycle-signals.test.js` (the Cert Spotter stub ends paging on `after=`, and the
RDAP call count includes the integrity step). Mongoose 8.24.11 comes from f01's commit, picked
unchanged so the lockfile merges cleanly.

## Outcome (2026-11-29)

Built as planned. Two calls made during the build:

- The settings notice sits next to the Retired domains form, and redirects go to `#retired`;
  browsers open the collapsed Watch settings when the fragment is inside it.
- The existing cycle test's Cert Spotter stub returned the same page forever. With a second CT
  query per cycle that drained the shared 60/min bucket and the test hung, so the stub now ends
  paging the way the real API does.
