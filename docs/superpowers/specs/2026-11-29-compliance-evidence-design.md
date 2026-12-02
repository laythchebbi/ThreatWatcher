# Compliance evidence export (feature 29), design

Date: 2026-11-29. Branch `claude/f29-compliance-c28804`, cut from `features-base`.
Row 29 of `2026-11-29-feature-research.md`. The owner approved building it as the row
describes; the calls below are this session's, recorded so they can be changed.

## What it does

A signed-in user picks a period (default: the last 90 days) and a language (English or
French) on a new page, `/compliance`, and downloads:

- one CSV per framework, built from that user's own records in the period;
- one PDF summary covering all four frameworks: the reference, what the records show (counts),
  and what they cannot show.

The export reads only. It adds no model, no schema field and no job.

Wording rule: every output says the records **support evidence for** a requirement. No
output says "compliant" or "conforme"; a test scans the CSV headers, the PDF text model and the
view for both words. An assessor decides whether a requirement is met, not the tool.

## References, checked 2026-11-29

| Framework                      | Reference used                                                                                                                                                                                                                                                                                                                                   | Checked against                                                                                                                                                                                                                       | Result                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PCI DSS v4.0.1                 | Req. 5.4 "Anti-phishing mechanisms protect users against phishing attacks"; 5.4.1 "Processes and automated mechanisms are in place to detect and protect personnel against phishing attacks."                                                                                                                                                    | Microsoft Learn, "Microsoft Entra ID and PCI-DSS Requirement 5" (quotes the PCI requirement table); PCI SSC blog "Just Published: PCI DSS v4.0.1"                                                                                     | Wording matches. v4.0.1 published June 2024; v4.0 retired 31 Dec 2024; 5.4.1 was future-dated to 31 Mar 2025 and is now in force. **The PCI SSC PDF itself was not read**: it sits behind a licence agreement this session did not accept.                                                                                                                                                                                                                  |
| ISO/IEC 27001:2022             | Annex A control 5.7 "Threat intelligence": information about information security threats is collected and analysed to produce threat intelligence.                                                                                                                                                                                              | iso.org catalogue page (edition 2022-10; Amd 1:2024 published 2024-02, climate action changes)                                                                                                                                        | Title and edition confirmed on iso.org. **Control text is paraphrased from secondary sources** (vendor guides); the standard is paywalled and ISO's browsing platform asks for terms this session did not accept. French title "Renseignements sur les menaces" is **unverified** (no French edition read). The export paraphrases; it never quotes ISO text.                                                                                               |
| NIS2, Directive (EU) 2022/2555 | Art. 23(4): (a) early warning within 24 h of becoming aware of a significant incident; (b) incident notification within 72 h; (c) intermediate report on request; (d) final report not later than one month after the incident notification; (e) progress report if still ongoing. Art. 23(3) defines "significant".                             | EUR-Lex HTML, OJ L 333, 27.12.2022, p. 80, English and French ("Obligations d'information"; "alerte précoce", "notification d'incident", "rapport final")                                                                             | Confirmed in both languages. Member states apply the measures from 18 Oct 2024 (Art. 41). Trust service providers have a 24 h notification instead of 72 h (Art. 23(4), second subparagraph); the export notes it and does not model it.                                                                                                                                                                                                                    |
| Quebec Law 25                  | Private sector Act (CQLR c. P-39.1) s. 3.6 (four cases of "confidentiality incident"), s. 3.8 (keep a register; a copy goes to the Commission on request). Regulation respecting confidentiality incidents (CQLR c. A-2.1, r. 3.1) s. 7 (eight register items), s. 8 (keep up to date, at least five years after the organisation became aware). | Official texts from Publications du Québec: statute 2021, c. 25 (French PDF, ss. 3.6 and 3.8 as enacted by s. 103 of that Act); Décret 1761-2022 of 30 Nov 2022, Gazette officielle Partie 2, 14 Dec 2022, no 50 (French), ss. 7 to 9 | Confirmed in French. In force on the fifteenth day after publication, which is 29 Dec 2022. **LégisQuébec (the consolidated text) was down (HTTP 502) all session**, so the current consolidation was not compared. The English field labels are this session's translation of the final French text; the June 2022 English draft says "body" and "a risk of serious injury" where the final text says "organisation" and "whether or not there is a risk". |

Each reference in the code carries `checkedOn: "2026-11-29"` and the source above; the PDF
prints both.

## What each CSV holds

All dates are ISO 8601 in UTC. Each row carries the framework reference and the phrase
"supports evidence for".

**PCI DSS 5.4.1** (`pci-dss-5.4.1.csv`). Two kinds of row:

- `lookalike_detection`: each lookalike first seen in the period (sighting): protected domain,
  lookalike, first and last seen, severity, state, and the signals that made it a phishing risk
  (resolves, MX, certificate, password form, login copy).
- `email_posture`: each protected domain's last SPF, DMARC and DKIM check: policies, selectors
  found, grade, checked at.

Limit printed in the PDF: the records show an automated mechanism that detects phishing
infrastructure aimed at staff and checks the domain's anti-spoofing records. They show nothing
about mail filtering, staff training or how staff are protected once a lure arrives.

**ISO/IEC 27001:2022 A.5.7** (`iso27001-a5.7.csv`). Each event in the period (an analysed
change to a lookalike, a weak posture, or a leak mention; every new mention produces an event, so
mentions are not listed twice): when, protected domain, subject, what was collected (source), the
analysis (kind, severity), and the outcome (the lookalike's or mention's current state, or
"recorded"). Limit: the records cover the threat information this tool
collects; the organisation's own analysis, distribution and use of it are outside them.

**NIS2 Art. 23 timeline** (`nis2-art23-timeline.csv`). Each high or critical event in the period
except `gone`, one row each, as a candidate only. Prefilled: detected at, early warning due
(+24 h), notification due (+72 h), final report due if the notification goes out at the 72 h mark
(+72 h then one calendar month; the 31st clamps to the month's last day). Left blank for the
entity: significant incident (yes/no), became aware at, early warning sent, notification sent,
final report sent. Limit: the clocks run from when the entity becomes aware of a **significant**
incident (Art. 23(3)); a detection here is not one by itself, and the entity, not the tool,
decides and submits.

**Quebec Law 25 register** (`law25-register.csv`). Each leak mention first seen in the period
becomes a draft row with the eight s. 7 items as columns. Prefilled where the record knows it:
item 2 (circumstances: source and matched terms, never the excerpt, which may hold personal
information) and item 4 (date the organisation could have become aware: when Threat Watcher
first saw it). Items 1, 3, 5, 6, 7 and 8 stay blank for the organisation. A last column gives
"keep until" (item 4 date + 5 years, s. 8). Limit: a mention is a lead; it belongs in the register
only if it is a confidentiality incident (s. 3.6) involving personal information the organisation
holds.

Supplier domains (`Domain.kind = "supplier"`, from the f08 branch) are left out of the NIS2 and
Law 25 files, which concern the customer's own incidents. On this base the field does not exist
and the filter matches every domain.

## Calls made here (change them if they are wrong)

- **One PDF, four CSVs.** Auditors file evidence per framework; the PDF is the cover sheet.
- **French CSVs use `;` as the separator, English ones `,`.** Excel in a French locale splits on
  `;`. Both start with a UTF-8 byte order mark so accents open correctly in Excel.
- **Formula injection guard.** Any cell that starts with `=`, `+`, `-`, `@`, tab or carriage
  return gets a leading `'`.
- **PDF library: `pdfkit` 0.20.2 with `wawoff2` 2.0.1**, the same pins the f06 (scheduled reports)
  session chose, so the two branches merge without a second PDF stack. The vendored WOFF2 fonts
  (IBM Plex Sans for sentences, JetBrains Mono for data) are decompressed to TTF in memory and
  embedded as subsets, so `pdffonts` shows only embedded fonts and no fallback. Producer and
  Creator metadata say "Threat Watcher".
- **Paper look, not the dark screen look.** The PDF is printed and filed: white page, dark text,
  the same fonts. The page itself uses the Ops Center look.
- **Account name in the PDF:** the profile's company if set, else the sign-in email.
- **Nav label "Audit export"** under Account; the route is `/compliance`.
- **Mongoose 8.24.11** in `app/` and `backend/`, as every sibling branch does, for the high
  advisory GHSA-gg4r-jv3p-qx3c (see the shared note `audit-mongoose-2026-11-29.md`).

## Files

New: `app/src/services/compliance/{frameworks,csv,collect,timeline,summary,pdf}.js`,
`app/src/routes/compliance.js`, `app/src/views/compliance.ejs`, tests
`app/tests/compliance-*.test.js`.

Shared, one line each: `app/src/app.js` (mount the router), `app/src/nav.js` (one entry).
Dependencies: `app/package.json`, `backend/package.json`, `package-lock.json`.

## Not built

- Storing NIS2 submissions or Law 25 register entries in the app (a register is the
  organisation's record; the CSV seeds it).
- Scheduled delivery of the export (f06 does scheduled reports).
- PCI DSS 5.4.1 testing procedure or Report on Compliance wording.
