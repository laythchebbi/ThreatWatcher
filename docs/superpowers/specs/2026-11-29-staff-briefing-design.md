# Staff briefing card — design (2026-11-29)

Feature #20 in `2026-11-29-feature-research.md`: one printable page per confirmed lure, ready to
send to staff, in English and French.

## What gets built

- **`/briefings`** (inside the app, Ops Center look): the lures worth a card, across all the
  user's domains, worst first. Each row links to the card in English, in French, or both, as
  HTML or PDF. A form sets the "report to" contact the cards name (stored on
  `User.briefingReportTo`, at most 120 characters). A sidebar entry under Watch.
- **`/briefings/:sid?lang=en|fr|both`**: the card as a standalone HTML page. Plain light
  layout for paper and email, not the dark theme: black on white, IBM Plex Sans for text,
  JetBrains Mono for the domains, a toolbar (print, PDF, language) that does not print.
  `both` puts the English page and then the French page, with a page break between.
- **`/briefings/:sid/pdf?lang=en|fr|both`**: the same card as a Letter-size PDF download
  (`staff-briefing-<lookalike>-<lang>.pdf`), drawn with `pdfkit` from the same card data.

Each card holds:

1. **The two addresses, one above the other**: our real domain, then the lookalike in a large
   monospace face with every changed character highlighted (yellow background and a dark red
   underline, so it survives grey printing) and a red bar where a character is missing. An
   IDN lookalike shows its Unicode form, which is what staff see in a browser.
2. **How to spot it**: one line per difference in plain words ("the number 0 in place of the
   letter "o"", "the Cyrillic letter "а" in place of "a"", "ends in ".co" instead of ".com"",
   "extra text: "-login""), then the facts the watch already holds: punycode form, registered
   recently (RDAP, within 180 days), set up to receive mail (MX), page asks for a password,
   page uses our name or looks like our site, has a padlock (with "a padlock does not mean a
   site is safe"), parked today.
3. **A screenshot**, when one exists. The app has no screenshot capture today (roadmap item 9,
   Playwright). The card service takes a screenshot provider
   (`setScreenshotProvider(fn)`, PNG or JPEG bytes, 2 MB cap, checked by magic bytes); the
   default returns nothing and the section is left out. Tests drive it with a stub PNG. When
   there is one it sits beside "How to spot it" (HTML and PDF), so the card stays one page.
4. **What to do**: five fixed steps (no clicks or attachments, never a password or code, no
   reply, payment or bank change without a call-back on a known number, report then delete,
   and what to do if you already clicked), naming the report-to contact or, when none is set,
   "your IT or security team" / "votre équipe TI ou sécurité".

## Calls made here (no owner decision needed)

- **"Confirmed lure".** The base has no confirm state; the triage session (#7) is adding
  ratings in its own `ratings` collection, not yet merged. Until then the list shows **open
  sightings at high or critical severity**, with a "show every open lookalike" switch, and a
  card can be made for any open sighting of the user's. Dismissed and ignored sightings get a 404. When #7 lands, the list query is the one place to switch to "rated as a threat".
- **French** is Quebec French (courriel, TI, Web), `«  »` with no-break spaces, a space before
  a colon and none before `?`/`!`.
- **No claim about where staff sign in.** "Our sign-in page is only on acme.com" would be
  false for anyone on Microsoft 365, so the steps only say never to type a password on the
  lookalike.
- **Mail wording stays honest about MX**: it says the domain can receive mail, so a reply goes
  to whoever controls it. It does not claim the domain sends mail.
- **PDF fonts.** fontkit fails to subset composite glyphs (é, à) from the WOFF2 files, so the
  PDF uses TTF copies of the same OFL families, rebuilt from the same `@fontsource@5.3.0`
  packages by `app/scripts/build-pdf-fonts.py` into `app/data/pdf-fonts/`, with Latin,
  Latin-ext, Cyrillic and Greek merged into the mono face so homoglyph letters print. A
  character outside those prints as `?` and its tell names the code point. Every font is
  embedded and subset (`pdffonts` checked).
- **Web fonts for the card.** `briefing.css` adds the JetBrains Mono 700 latin-ext, cyrillic
  and greek WOFF2 subsets (same package, `unicode-range`), and lists JetBrains Mono second in
  the sentence font, so a homoglyph letter draws in the vendored face on screen and in a
  browser print, as in the PDF. Checked with `pdffonts` on a Chrome print of a Cyrillic card.
- **pdfkit 0.20.2**, not 0.21.0, which was published nine days ago.
- **mongoose 8.24.11** (GHSA-gg4r-jv3p-qx3c), the pin the other feature branches use, so the
  audit gate is green and lockfiles merge.
- The diff is a Damerau-Levenshtein alignment on the first label, with the rest of the name
  compared whole as the ending. When fewer than half of our name's characters survive in
  place, the card says "a different name made to look like ours" instead of a list of edits.
- **PDF metadata** names Threat Watcher as producer and creator, not the PDF library.
- The card data sits on `res.locals.briefing` between the loader and the handlers, so the
  shared `types/express.d.ts` stays untouched.

## Not in scope

Sending the card by email (owners forward the PDF themselves), screenshot capture, per-card
editing, and a confirm button (that is #7).
