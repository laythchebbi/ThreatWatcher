# Phone, payment and chat-handle extraction (feature #18) — design

Date: 2026-11-29. Row 18 of `2026-11-29-feature-research.md`. Branch `claude/f18-extract-80a34f`, cut
from `features-base`.

## What it does

Scam pages on lookalike domains often skip the password form and ask the victim to call a
"support" number, pay to an IBAN, or message a WhatsApp or Telegram account. The same number
or account tends to show up on several domains from one operator. This feature:

1. extracts from each fetched lookalike page, and from each leak mention excerpt:
   - phone numbers,
   - IBANs that pass the ISO 13616 length and mod-97 checks,
   - WhatsApp numbers, WhatsApp group invites and `wa.me/message` links,
   - Telegram handles and invite links;
2. stores the values on the sighting (`Sighting.http.contacts`), refreshed with each page fetch;
3. links lookalikes that share a value, across all of the user's domains, and links a leak
   mention to the lookalikes that carry one of its values;
4. shows the values on the domain page, with IBANs masked to the last 4 characters.

## Decisions

- **Plain code, not libphonenumber-js.** libphonenumber-js would check numbers against each
  country's numbering plan, but it needs a default country for national numbers, and a lookalike
  page does not tell us one. Linking only needs the same normalized digits on two pages. A new
  dependency also means another lockfile change for the owner to merge across 31 branches, and
  more audit drift. False positives are kept down with rules instead: a number without `+`/`00`
  only counts within 48 characters after a contact word (call, phone, support, WhatsApp, appelez,
  téléphone, teléfono...) or inside a `tel:` link. Dates, IP addresses, runs of one digit and
  anything outside 8 to 15 digits are dropped, and IBANs are cut out of the text before the phone
  scan. A `+1`/NANP 10-digit number is normalized to `+1XXXXXXXXXX`; other national numbers keep
  their digits as written. If the owner later wants per-country validation, `extractPhones` is
  the only function that changes.
- **IBAN check** is the full ISO 13616 test: a country code from the SWIFT registry list with
  its fixed length, then mod-97 = 1 on the rearranged number. The country list is a constant in
  the module. Lowercase or spaced IBANs are accepted and normalized to uppercase without spaces.
- **"Store only for sightings"** is read as: extracted values are persisted only on the
  `Sighting` document of the lookalike they came from. Nothing else is stored: there is no
  global contacts collection, the customer's own page (fetched for the similarity reference) is
  not stored, and leak mention values are re-extracted from the excerpt (already stored) when
  the page renders. Excerpts can hold victims' details, so this adds no new copy of them.
- **Where values come from on a page:** visible text (after the existing hidden-element strip in
  `http.js analyse`) plus every `a[href]`: `tel:`, `wa.me`, `api.whatsapp.com`, `whatsapp://`,
  `chat.whatsapp.com`, `t.me`, `telegram.me`, `telegram.dog`, `tg://resolve`. At most 20 values
  per page.
- **Link key:** a phone number and a WhatsApp number with the same digits are one key (`num:`),
  so a support line on one page links to a WhatsApp link on another. IBANs, Telegram handles and
  invites have their own keys.
- **Masking:** the UI prints an IBAN as `•••• 1234` with an `aria-label` of "IBAN ending 1234".
  The full value never reaches the HTML, not even in attributes or anchors (shared groups are
  anchored by index, not by value). A test pins this.
- **Ignored lookalikes are left out of linking.** "Ignored" is where defensive registrations
  (very likely the customer's own) end up, and their pages carry the real support number. Linking
  them to a scam clone that copied the number would mislead, so ignored sightings show no contact
  lines and join no group. Dismissed sightings still link.
- **A number contact word must sit in the same sentence.** The fixture page's footer reference
  number was read as a phone because "WhatsApp" appeared in the previous sentence; a `. ! ? ; · |`
  break between the word and the number now cancels it.
- **Mixed groups** (the same digits as a phone on one page and on WhatsApp on another) are
  labelled "Phone / WhatsApp".
- **No new event kind.** Adding `contact_found` would touch `Event`'s kind list, the severity
  table and the event labels, which other sessions also edit. The values ride on the existing
  `page_live` / `page_mimics_login` signals. Follow-up if the owner wants an alert.

## UI

Domain page (`views/domain.ejs`, Ops Center look, existing tokens only):

- Evidence column: one `contact` line per value (kind tag, value), with a `shared ×N` chip that
  links to the shared-contacts panel entry.
- New side panel **Shared contacts**: each value that appears on two or more lookalikes, with
  links to each lookalike (`/domains/<id>#s-<sightingId>`; the page script opens the tab that
  holds the row).
- Leak mentions: values found in the excerpt are listed under it, with "also on <lookalike>"
  links when a lookalike carries the same value.

## Files

New: `app/src/services/contacts/extract.js` (pure extractors), `app/src/services/contacts/links.js`
(grouping + query), `app/src/views/partials/contacts-*.ejs`, tests and fixtures.

Shared files touched (small edits): `app/src/services/watch/http.js` (`analyse` also returns
`contacts`), `app/src/models/sighting.js` (adds `http.contacts`), `app/src/routes/domains.js`
(one query, one render field), `app/src/views/domain.ejs` (includes, row id, hash-to-tab script),
`app/scripts/seed-demo.js` (demo values). `diff.js` needs no change: it already stores every page
fact except `visibleText`.

## Not covered

- No check that a number is reachable or which country it belongs to.
- A value copied from the customer's own site (a full clone) is linked like any other; it is not
  filtered out.
- Images (numbers drawn in a banner) are not read. QR codes are feature #23.
