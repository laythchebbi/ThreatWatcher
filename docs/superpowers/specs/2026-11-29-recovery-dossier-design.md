# Domain recovery dossier: design (feature 24)

Row 24 of `2026-11-29-feature-research.md`: map the evidence to the UDRP elements, name the
forum by TLD (WIPO or another UDRP provider, URS for eligible gTLDs, CIRA CDRP for .ca), and
say "Not legal advice". The owner approved the row as written. Branch
`claude/f24-recovery-e9793c`. Plan: `docs/superpowers/plans/2026-11-29-recovery-dossier.md`.

## What it does

From any open lookalike on a domain page, a **Dossier** link opens
`/domains/:id/sightings/:sid/dossier` (`?lang=fr` for French). The page and its PDF
(`…/dossier.pdf?lang=en|fr`) hold:

1. The full "Not legal advice" notice, at the top and bottom of the page and in the header
   and footer of every PDF page.
2. What was observed: registrar and registration date (RDAP), DNS, first certificate, page
   status and title, severity.
3. Where a complaint would go, by TLD, with each policy's text date, the approved providers
   and their fees, each fee with the date it was read and, where the provider states one, its
   effective date.
4. Evidence by element, three sections in a fixed order, each with the forum paragraph
   numbers, the observed facts (marked "supports this element" or "context") and what the
   owner still has to add.
5. Next steps before filing, the observation log (this lookalike's events), and sources.

## Decisions taken here (no owner input needed)

- **"Confirmed" means open.** The model has no "confirmed" state; dismissed and ignored
  lookalikes get no dossier (409). A lookalike whose RDAP matches the customer's own domain
  (`rdap.defensive`) gets a warning at the top, not a refusal.
- **No legal conclusion.** Evidence carries "supports" or "context", never a score or a
  likelihood of success. The trademark itself is always listed as a gap: the app watches a
  domain name, not a mark.
- **One localized model, two renderers.** `build.js` returns every string already in the
  reader's language; `dossier.ejs` and `pdf.js` only lay it out, so the page and the PDF
  cannot disagree.
- **Quebec French**, ISO dates in both languages, no-break space before French colons and in
  amounts (`1 500 $ US`), decimal comma for scores.
- **PDF on white paper.** The app has one dark theme; a dossier goes to a lawyer and gets
  printed, so the PDF uses print colours (all at least 7:1 on white) and the app's three font
  families. Letter size.
- **Fonts.** fontkit (pdfkit's subsetter) crashes on WOFF2 composite glyphs such as é, so
  the PDF embeds TrueType copies made from the vendored WOFF2 by
  `app/scripts/build-pdf-fonts.py` into `app/data/pdf-fonts/` (licences copied beside them).
  `pdffonts` on the rendered samples lists exactly ChakraPetch-Bold, JetBrainsMono-Regular,
  IBMPlexSans-Regular and IBMPlexSans-SemiBold, all embedded and subset; no fallback font.
- **No generator trace.** PDF Creator, Producer and Author are "Threat Watcher"; a test
  checks the bytes hold no "PDFKit".
- **pdfkit 0.20.2**, the same exact version f06 (reports) uses, so the lockfiles merge.
- **mongoose 8.24.11** in `app` and `backend`, the same pin as f01, because 8.24.4 fails the
  audit gate (GHSA-gg4r-jv3p-qx3c and others, high).
- **Country codes other than .ca.** Named only where the registry's policy was confirmed
  today (.uk, .eu, .fr, .us, .io, and .co which uses the UDRP). Those policies' tests differ
  from the UDRP, so the dossier names the forum, gives no paragraph numbers and says the
  evidence is arranged under the UDRP's elements. Any other two-letter TLD and any IDN TLD is
  not guessed: the dossier points to the WIPO ccTLD database.
- **CDRP wording.** For .ca the element titles follow the CDRP: confusing similarity to a mark
  held before the registration, "some evidence" of no legitimate interest, and bad faith at
  registration only.

## Facts, read 2026-11-29 from primary sources

| Fact                            | Value                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Source (page date)                                                                                                                                                            |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| UDRP elements                   | 4(a)(i) identical or confusingly similar to a mark the complainant has rights in; (ii) no rights or legitimate interests; (iii) registered and being used in bad faith. 4(b) bad faith, 4(c) legitimate interest. Remedy 4(i): cancellation or transfer                                                                                                                                                                                                                                                             | icann.org/resources/pages/policy-2024-02-21-en (updated 2024-02-21)                                                                                                           |
| UDRP providers                  | ADNDRC, CIIDRC, CAC, Forum, WIPO (ACDR is listed as former)                                                                                                                                                                                                                                                                                                                                                                                                                                                         | icann.org/resources/pages/providers-6d-2012-02-25-en (no date)                                                                                                                |
| WIPO UDRP fee, 1 to 5 domains   | USD 1,500 one panelist; USD 4,000 three                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | wipo.int/amc/en/domains/fees/ (states "valid as of December 1, 2002")                                                                                                         |
| Forum UDRP fee, 1 or 2 domains  | USD 1,330 one panelist; USD 2,660 three                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | adrforum.com UDRP Fee Schedule PDF (no effective date; file 2022-08-22)                                                                                                       |
| URS scope                       | Required for 2012-round gTLDs by Specification 7 of the base registry agreement (2024-01-21). Legacy agreements with a URS clause: .org, .info, .biz, .asia (2019-06-30), .mobi (2017-03-30), .pro (2015-10-01), .cat (2015-10-08), .tel (2016-12-01), .travel (2015-10-09), .jobs (2015-02-20). None in .com (2024-12-01) or .net (2023-07-01)                                                                                                                                                                     | itp.cdn.icann.org registry agreements                                                                                                                                         |
| URS mark, standard, remedy      | Word mark: valid national or regional registration in current use, court-validated, or protected by statute or treaty (1.2.6.1); clear and convincing evidence (8.2); 500-word free text (1.2.7); 14 days to respond (5.1); suspension for the rest of the term, one-year extension at commercial rates (10.2, 10.3), no other remedy (10.4)                                                                                                                                                                        | newgtlds.icann.org URS Procedure PDF (2013-03-01, updated 2024-02-21)                                                                                                         |
| URS providers                   | Forum, ADNDRC, MFSD                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | icann.org/resources/pages/urs-2014-01-09-en                                                                                                                                   |
| **URS fee (was unverified)**    | Forum USD 375 for 1 to 14 domains (USD 400 for 15 to 30, USD 500 for 31 to 50); ADNDRC USD 360 for 1 to 5; MFSD EUR 550 for the first domain plus EUR 100 each further, valid from 2024-01-15                                                                                                                                                                                                                                                                                                                       | Forum URS Fee Schedule PDF (Supplemental Rule 18; no effective date, file 2022-08-22; checked twice, once by reading the PDF text here); adndrc.org/urs; urs.mfsd.it/urs-fees |
| CDRP                            | Version 1.3, 2011-08-22. 4.1: (a) confusingly similar to a mark the complainant had rights in before the registration and still has, (b) registered in bad faith under 3.5, both on a balance of probabilities; (c) some evidence of no legitimate interest under 3.4. Bad faith at registration only. 1.4: Canadian Presence Requirements, unless the complaint relates to a CIPO-registered trademark the complainant owns. Remedy 4.3: deletion or transfer; 4.5: transfer only to a complainant meeting the CPR | cira.ca CDRP page (read in a browser; CIRA blocks automated fetches)                                                                                                          |
| CDRP providers                  | CIIDRC and Resolution Canada                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | cira.ca/en/legal-policy-and-compliance/cdrp-process/                                                                                                                          |
| CIIDRC CDRP fee, 1 or 2 domains | CAD 1,500 filing plus CAD 1,850 panel (one) or CAD 3,000 (three): CAD 3,350 or CAD 4,500, before tax; effective 2026-09-01                                                                                                                                                                                                                                                                                                                                                                                          | ciidrc.org/cdrp-process-graphic/cdrp-fee-schedule/ (checked twice)                                                                                                            |
| .ca and the UDRP                | CDRP 1.1 makes the CDRP the forum for .ca                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | CIRA CDRP                                                                                                                                                                     |
| .uk                             | Nominet DRS; WIPO has administered cases since 2026-07-07                                                                                                                                                                                                                                                                                                                                                                                                                                                           | nominet.uk/service-update-dispute-resolution-service/                                                                                                                         |
| .eu                             | .eu ADR; CAC and WIPO                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | eurid.eu/en/manage-your-eu/domain-name-disputes/                                                                                                                              |
| .fr                             | SYRELI (Afnic college) and PARL EXPERT (experts chosen by Afnic and WIPO)                                                                                                                                                                                                                                                                                                                                                                                                                                           | afnic.fr ADR page                                                                                                                                                             |
| .us                             | usDRP (AAA, Forum) and usRS                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | about.us/policies, about.us/policies/dispute-providers                                                                                                                        |
| .co                             | UDRP through WIPO                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | wipo.int/amc/en/domains/cctld/co/                                                                                                                                             |
| .io                             | .IO DRP, a UDRP variation (bad faith in registration or use), WIPO                                                                                                                                                                                                                                                                                                                                                                                                                                                  | wipo.int/amc/en/domains/cctld/io/                                                                                                                                             |

Everything above lives in `app/src/services/dossier/policies.js` with the same dates;
refresh both together.

## Not verified

- Resolution Canada's CDRP fees: its site had an expired TLS certificate on 2026-11-29. The
  dossier lists it without fees and links CIRA's provider page instead.
- Whether the .museum, .aero, .coop, .name, .xxx and .post agreements add the URS. The dossier
  says UDRP and that the URS was not checked.
- The .mobi and .jobs agreements read are the versions ICANN links; not confirmed as latest.
- WIPO's fee page still says "valid as of December 1, 2002"; Forum's PDFs carry no effective
  date. The dossier shows the read date and tells the reader to check the provider's page.
- CIRA's French policy page refused automated reads, so the French policy title is a
  translation ("Politique de règlement des différends relatifs aux noms de domaine de
  l'ACEI"), with the CDRP acronym kept. The French UDRP element wording follows WIPO's French
  guide.
- Provider home-page links other than the fee pages were checked for a response only
  (ADNDRC answered 406 to a script, which looks like bot filtering).

## Files

New: `app/src/services/dossier/{policies,forum,elements,i18n,build,pdf}.js`,
`app/src/routes/dossier.js`, `app/src/views/dossier.ejs`, `app/data/pdf-fonts/*`,
`app/scripts/build-pdf-fonts.py`, `app/scripts/render-dossier-sample.js`, four test files.
Shared, one line each: `app/src/app.js` (mount), `app/src/views/domain.ejs` (link).
Dependencies: `app/package.json` (pdfkit 0.20.2, mongoose 8.24.11), `backend/package.json`
(mongoose 8.24.11), `package-lock.json`.
