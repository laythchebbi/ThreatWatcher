# Scheduled reports — design (feature #6, 2026-11-29)

Row 6 of `2026-11-29-feature-research.md`: a monthly or quarterly PDF and CSV per user with new
lookalikes, time to detect, reported versus removed and time to removal, the posture trend and
the actions taken. English and French (Quebec conventions). A shareable edition leaves out all
leak data. Delivered by email through `lib/mailer.js` and `lib/mail-templates.js`.

## What the report says, and where each number comes from

| Section                 | Source today                                                                                                                                                                                                                                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| New lookalikes          | `Sighting` rows with `baseline: false` and `firstSeenAt` in the period. Severity, live now (`dns.resolves` and not `inactive`), login form (`http.hasPasswordForm`). "Stopped resolving" counts distinct sightings with a `gone` event in the period.                                                         |
| Time to detect          | `firstSeenAt − rdap.registeredAt` for the same rows, when RDAP gave a registration date not after `firstSeenAt`. Median, 90th percentile, share within 24 h, four buckets. The report states how many rows had a date ("known for N of M").                                                                   |
| Reported versus removed | No takedown data exists on this base (feature #5 is built separately). The section prints, clearly empty, "n/a" in each figure and "Takedown requests are not tracked in Threat Watcher today, so this section has no figures." `services/reports/takedowns.js` is the single hook #5 fills in (shape below). |
| Posture trend           | New `PostureSnapshot` collection. The report scheduler copies each domain's `posture` into it whenever `posture.checkedAt` is newer than the last copy (hourly, from its own tick, so the watch cycle is not edited). Grade at period start, each check inside the period, grade at end.                      |
| Actions taken           | New `ActionLog` collection: one row per dismiss, ignore or reopen on a lookalike or a leak mention, written by the two transition routes in `routes/domains.js`. Plus the state today of the period's new lookalikes (open, dismissed, ignored).                                                              |
| Leak mentions           | Full edition only: `Mention` rows first seen in the period, by source (dark web, HIBP), severity, matched terms. No excerpts in the report.                                                                                                                                                                   |

Takedown hook shape, for #5: `takedownStats({ userId, domainIds, start, end })` returns `null`
(no data) or `{ reported, removed, refused, open, medianHoursToRemoval, rows: [...] }`.

## Editions and the leak rule

`buildReport()` builds a plain object; the PDF and CSV renderers only read that object. The
shareable edition has no `leaks` key and no mention actions, so neither renderer can print leak
data. Tests check the object, the CSV text, and that the shareable build never queries `Mention`.

## Schedule

- `User.reports` (added fields): `cadence` (`off` | `monthly` | `quarterly`, default off),
  `lang` (`en` | `fr`), `edition` (`full` | `shareable`), `lastPeriod` (key of the last period
  sent, "2026-11" or "2026-Q4"), `lastError`.
- Periods are calendar months or quarters in the user's time zone (`User.timezone`).
- A report is due once the period has ended and local time has reached 08:00 on the first day
  of the next period, the user's email is verified, and `lastPeriod` differs. The hourly tick
  claims the period atomically (`lastPeriod` compare-and-set) before it builds and sends, and
  puts the old value back if sending fails, so the next tick retries.
- Turning reports on (or changing cadence) sets `lastPeriod` to the period that just ended, so
  the first email is the next one, not an immediate back-fill. The settings page offers that
  last period as a download instead.

## Files

- PDF: pdfkit 0.20.2, US Letter, the Ops Center palette (dark pages, cyan accent, severity
  colours from `styles.css`). Fonts are the vendored WOFF2 files in `src/public/fonts/`,
  decompressed in memory by wawoff2 (fontkit cannot subset WOFF2: it reads the transformed
  `glyf` table as plain TrueType and crashes on composite glyphs). Chakra Petch for headings,
  IBM Plex Sans for text, JetBrains Mono for figures and domains. pdfkit's standard fonts are
  never used, so no Helvetica or serif fallback can appear; `pdffonts` checked by hand.
- CSV: two files, `…-lookalikes.csv` (one row per new lookalike) and `…-summary.csv`
  (section, domain, metric, value, note). UTF-8 with BOM. English uses `,` and `.`; French
  uses `;` and the decimal comma (the fr-CA list separator in Excel). Dates are ISO 8601 UTC.
  Cells starting with `= + - @` or a tab are prefixed with `'` (formula injection).
- Email: one message with the PDF and both CSVs attached, subject and short summary in the
  report language (`mail-templates.js` `scheduledReport`).

## French (Quebec)

"domaine sosie" (the term the Canadian Centre for Cyber Security uses), "Web clandestin",
"courriel", "délai de détection", "retrait". Non-breaking space before the colon and inside
« », none before ; ! ?. Decimal comma, non-breaking space as thousands separator and before
%, "5 h". Dates as "1er novembre 2026". No em or en dashes in any report string.

## Settings

New tab Settings → Reports: cadence, language, edition, Save; and downloads of the last
complete month and quarter (PDF and both CSVs, in the chosen language and edition). Downloads
are rate limited per user (30 an hour).

## Calls made without asking

- One PDF design, dark, because the product has one dark theme. A print-friendly light
  variant is a follow-up if customers ask.
- Detection lag is measured from the RDAP registration date. Certificate issuance is not used
  as a fallback start: a certificate can predate a re-registration.
- Lookalikes from the baseline scan are left out of "new" (they existed before monitoring).
- The posture history starts when this feature ships; earlier reports show the current grade
  only, with "no earlier check on record".
- The shared `mongoose` pin goes to 8.24.11 (high advisory on the base), the same exact
  version the f01 session chose, so lockfile merges stay trivial.
