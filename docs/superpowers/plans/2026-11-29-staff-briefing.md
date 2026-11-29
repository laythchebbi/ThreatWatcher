# Staff briefing card — plan (2026-11-29)

Spec: `docs/superpowers/specs/2026-11-29-staff-briefing-design.md`. TDD, one commit per task,
explicit paths. All new code under `app/src/services/briefing/`, `app/src/routes/briefing.js`,
`app/src/views/briefing/`, `app/src/public/css/briefing.css`.

## Task 1 — lookalike diff (`services/briefing/diff.js`)

- Test `tests/briefing-diff.test.js`: substitution (`acme-c0rp.com`), insertion
  (`acme-corrp.com`), deletion (`acmecorp.com`), swap (`acme-copr.com`), ending
  (`acme-corp.co`), combosquat text (`acme-corp-login.com`), Cyrillic homoglyph
  (`xn--cme-corp-...` from `аcme-corp.com`), an unlike name. Each gives the fake segments
  (`same` / `changed` / `added` / gap), the real segments, and the change list.
- Build `compareDomains(real, fake)`.

## Task 2 — card data and wording (`services/briefing/strings.js`, `card.js`)

- Test `tests/briefing-card.test.js`: EN and FR phrases for each change kind; signal tells
  appear only when the sighting holds the fact (MX, password form, brand/similarity, cert,
  parked, RDAP within 180 days); report-to contact and the default; company name; no dash
  characters in either language; screenshot provider accepted only for PNG/JPEG under 2 MB.
- Build `buildCard({ sighting, domain, user, lang, now })`.

## Task 3 — PDF (`services/briefing/pdf.js`, fonts)

- `scripts/build-pdf-fonts.py` + `data/pdf-fonts/` (TTF, licences, README).
- Test: the PDF starts `%PDF-`, has one page per language, embeds the three fonts, contains
  the lookalike text (pdfkit text is hex glyph ids, so check page count and font names in the
  raw bytes; `pdffonts` and `pdftotext` run by hand).
- Build `renderPdf(cards)` → Buffer.

## Task 4 — routes, views, nav, setting

- Test `tests/briefing-routes.test.js`: anonymous → login redirect; list shows high/critical
  open sightings only, `?all=1` shows every open one; another user's sighting and a dismissed
  one → 404; card HTML in en/fr/both with the right `lang`, highlighted marks and no Ops
  Center stylesheet; PDF has `application/pdf` and attachment filename; report-to saves,
  trims, refuses 121 characters, and shows on the card.
- Build `routes/briefing.js`, `views/briefing/index.ejs`, `views/briefing/card.ejs`,
  `public/css/briefing.css`, `User.briefingReportTo`, one line each in `app.js` and `nav.js`.

## Task 5 — gates and render check

- `npm run lint`, `npm run typecheck`, `npm test`, `npm audit` (0 high/critical).
- Boot on a port ≥ 4200 with seeded data, look at the HTML card in the browser, run
  `pdffonts` on a downloaded PDF, stop the server.
