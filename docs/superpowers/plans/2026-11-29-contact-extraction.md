# Contact extraction (feature #18) — plan

Spec: `docs/superpowers/specs/2026-11-29-contact-extraction-design.md`. TDD for every task; run
`npm run lint`, `npm run typecheck`, `npm test`, `npm audit` before the last commit.

## Task 0 — audit gate

`features-base` fails `npm audit` (mongoose high). Pin `mongoose` 8.24.11 in `app/` and
`backend/`, same exact version as the f01 session, so branches merge cleanly.

## Task 1 — IBAN extractor

`app/src/services/contacts/extract.js`: `isValidIban`, `extractIbans(text)`.
Tests: published example IBANs (GB, DE, FR, NL, BE, CH, TN) pass; one changed digit fails; wrong
length for the country fails; unknown country fails; spaced and lowercase input normalizes.

## Task 2 — phone extractor

`extractPhones(text, hrefs)`. Tests: `+` and `00` numbers anywhere; national numbers only after a
contact word; `tel:` hrefs; NANP normalized to `+1`; dates, IPs, order numbers, 7-digit and
16-digit runs dropped; digits inside an IBAN not read as a phone.

## Task 3 — WhatsApp and Telegram

`extractChat(text, hrefs)`. Tests: `wa.me/<n>`, `api.whatsapp.com/send?phone=`, `whatsapp://`,
`chat.whatsapp.com/<code>`, `wa.me/message/<code>`; `t.me/<handle>`, `t.me/s/<handle>`,
`t.me/+code`, `t.me/joinchat/code`, `telegram.me`, `tg://resolve?domain=`; `@handle` only near
"telegram"; reserved t.me paths (`share`, `addstickers`...) ignored; handle length rules.

## Task 4 — `extractContacts` + page wiring

`extractContacts({ text, hrefs })` merges, dedupes, caps at 20. `http.js analyse` returns
`contacts`; `Sighting.http.contacts` schema. Fixture `tests/fixtures/page-support-scam.html`:
fetchPage over a stub returns the expected contacts; hidden elements are not read; a cycle test
shows the values persisted on the sighting.

## Task 5 — linking

`app/src/services/contacts/links.js`: `linkKey`, `groupShared(rows)` (pure), `contactIndex(userId,
{ Sighting })`, `mentionContacts(mentions, index)`. Tests: groups need two distinct sightings;
phone and WhatsApp with the same digits link; cross-domain links; per-user isolation.

## Task 6 — UI

Partials for evidence lines, shared panel, mention values; route passes `contacts`. Tests on the
rendered page: values shown, IBAN masked and full IBAN absent from the HTML, shared links point at
both lookalikes, mention link shown, another user's sightings never linked. Seed-demo values.
