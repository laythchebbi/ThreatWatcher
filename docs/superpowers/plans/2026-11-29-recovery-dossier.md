# Domain recovery dossier: plan (feature 24)

Spec: `docs/superpowers/specs/2026-11-29-recovery-dossier-design.md`. Branch
`claude/f24-recovery-e9793c`, cut from `features-base`. TDD for every task; the four gates
(`npm run lint`, `npm run typecheck`, `npm test`, `npm audit` with 0 high or critical) close
the plan.

## Task 1: facts from primary sources

- Read the UDRP, URS Procedure, CIRA CDRP and the provider fee pages; record each figure
  with its URL, the page's own date and the date read (2026-11-29) in
  `app/src/services/dossier/policies.js`.
- Test (`tests/dossier-forum.test.js`): every policy and provider has an `https` URL; every
  fee has an amount, an ISO currency, an `asOf` date and a source URL.

## Task 2: forum by TLD

- `app/src/services/dossier/forum.js`: `tldOf(name)`, `forumsFor(name)`.
- Tests: `.com`/`.net` give UDRP only; `.org`/`.info`/`.biz` and a 2012-round TLD give UDRP
  and URS; `.ca` gives CDRP only; other two-letter TLDs and IDN TLDs are not guessed
  (`checkRegistry: true`).

## Task 3: evidence to elements

- `app/src/services/dossier/elements.js`: `mapEvidence({ domain, sighting, events, mentions })`
  returns three elements (`similar`, `no_interest`, `bad_faith`), each with evidence codes
  (`supports` or `context`) and gaps the owner must fill, plus facts, the event log and
  warnings.
- Tests (`tests/dossier-elements.test.js`): similarity, homograph and brand-in-name for
  element 1; login clone, page copy, parked and empty names for element 2; registration
  date, quick certificate, MX, leak mentions that name the lookalike for element 3; the
  mark and prior-rights gaps are always present; defensive and inactive warnings.

## Task 4: English and French words

- `app/src/services/dossier/i18n.js`: `STRINGS.en`, `STRINGS.fr` (Quebec French), `fill`,
  `money`.
- Tests (`tests/dossier-i18n.test.js`): same keys and placeholders in both languages; no em
  or en dashes; no agency words; every policy, provider and fee in the data has words.

## Task 5: one localized model, two renderers

- `app/src/services/dossier/build.js`: `buildDossier(...)` returns every string already
  localized.
- `app/src/views/dossier.ejs`: the page, Ops Center look, notice at top and bottom.
- `app/src/services/dossier/pdf.js`: pdfkit, Letter, white paper, TrueType copies of the
  app fonts in `app/data/pdf-fonts/` (built by `app/scripts/build-pdf-fonts.py`), header and
  footer notice stamped on every page, no generator name in the metadata.
- `app/src/routes/dossier.js`: `GET /domains/:id/sightings/:sid/dossier[.pdf]?lang=en|fr`,
  own domain only, open sightings only (409 otherwise).
- Shared files, one line each: `app/src/app.js` mounts the router; `app/src/views/domain.ejs`
  adds a "Dossier" link on open rows.
- Tests (`tests/dossier-route.test.js`): both languages render; `.ca` names CDRP and not
  UDRP; a new gTLD adds URS; 404 for another user's domain, 409 for a dismissed lookalike;
  the PDF downloads with a stable file name, has no `PDFKit` string, and (where `pdftotext`
  exists) every page says not legal advice.

## Task 6: check the output

- Render both PDFs, run `pdffonts` (all fonts embedded, no fallback serif) and `pdftotext`.
- Run the four gates; commit with explicit paths.
