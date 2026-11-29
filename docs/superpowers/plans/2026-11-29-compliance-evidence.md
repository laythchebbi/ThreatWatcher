# Compliance evidence export, plan

Spec: `docs/superpowers/specs/2026-11-29-compliance-evidence-design.md`. TDD: each task writes
the failing test first, then the code. Gates after the last task: `npm run lint`,
`npm run typecheck`, `npm test`, `npm audit --audit-level=high`.

## Task 0: dependencies

- Pin `mongoose` 8.24.11 in `app/package.json` and `backend/package.json`.
- Add `pdfkit` 0.20.2 and `wawoff2` 2.0.1 to `app/package.json` (same pins as f06).
- `npm install` from the root; `npm audit --audit-level=high` exits 0.
- Commit: `chore: mongoose 8.24.11, pdfkit and wawoff2 for the evidence export`.

## Task 1: framework references (`services/compliance/frameworks.js`)

Test `tests/compliance-frameworks.test.js`: four frameworks with ids `pci`, `iso`, `nis2`,
`law25`; each has `en` and `fr` title, citation, paraphrase, limit, `source` and
`checkedOn: "2026-11-29"`; the Law 25 register has the eight s. 7 items in both languages; no text
contains "compliant" or "conforme"; every text says "supports evidence for" /
"appuie la preuve".

## Task 2: CSV writer (`services/compliance/csv.js`)

Test `tests/compliance-csv.test.js`: quoting of `"`, separator, newline; `;` for French, `,` for
English; BOM; formula guard on `=`, `+`, `-`, `@`, tab, CR; dates as ISO UTC; null as empty.

## Task 3: NIS2 clock (`services/compliance/timeline.js`)

Test `tests/compliance-timeline.test.js`: +24 h, +72 h, +72 h then one calendar month,
31 January clamps to the end of February (leap and non-leap years), UTC throughout.

## Task 4: collect records (`services/compliance/collect.js`)

Test `tests/compliance-collect.test.js` (mongodb-memory-server): only the user's own rows; only
the period; NIS2 rows are high/critical and never `gone`; Law 25 rows never carry the excerpt;
posture rows for each domain with a posture check; a `kind: "supplier"` domain is skipped for
NIS2 and Law 25 (inserted through the raw collection, since the field is not in the base schema).

## Task 5: rows per framework, both languages

Same file as Task 4 or `compliance-rows.test.js`: headers in English and French; enum values
translated (severity, state, record type); each row carries the reference and the
"supports evidence for" column.

## Task 6: PDF summary (`services/compliance/summary.js`, `pdf.js`)

Test `tests/compliance-pdf.test.js`: `buildSummary(data, lang)` returns sections with counts and
limits, references with checked dates, no banned words; `renderPdf(model)` returns a Buffer that
starts with `%PDF-`, ends with `%%EOF`, embeds `/FontFile2` fonts and sets Producer to
"Threat Watcher". Manual: `pdffonts` and `pdftotext` on an EN and an FR sample in the scratchpad.

## Task 7: route and page

Test `tests/compliance-route.test.js`: signed out redirects to `/login`; the page renders with
the four downloads; `GET /compliance/<framework>.csv?lang=fr&from=&to=` returns
`text/csv; charset=utf-8` with a `Content-Disposition` filename; bad framework 404; bad dates 400;
`GET /compliance/summary.pdf?lang=en` returns `application/pdf`; another user's rows never appear.
Mount in `app.js`, add the nav entry.

## Task 8: gates and hand-over

Run the four gates, commit with explicit paths, write the shared note.
