# Defensive registration advisor — design (2026-11-29)

Feature #14 of `2026-11-29-feature-research.md`: rank the permutations of a protected domain
that nobody has registered yet, and suggest the short list worth buying before an attacker
does. No affiliate links, no registrar recommendations, no buy buttons.

## What it ranks

Candidates for one protected domain:

1. `Domain.lastPermutation`: the dnstwist output (plus combosquats) the watch cycle stored.
2. Names an AI assistant invented for the brand. Two inputs, both optional:
   - a source registered in code by feature #13 (`registerAiNameSource(async (domain) => string[])`
     in `services/advisor.js`), built in parallel; until it lands the list is empty;
   - a list the user pastes on the page (`?ai=` on a GET form, at most 50 names, 4000 characters).

AI names are reduced to their registrable domain (`login.acme-help.com` becomes `acme-help.com`)
with a short built-in list of two-part suffixes (`co.uk`, `com.au` and the like). There is no
Public Suffix List in the dependencies; a rare suffix outside that list is treated as one label.

## What counts as unregistered

The app makes no live lookup for this page. A candidate is dropped when the watch has any
evidence it exists or is owned:

- a `Sighting` row with `dns.resolves`, `inactive` (it resolved once), `rdap.registeredAt`,
  `rdap.fetchedAt`, `cert.firstIssuedAt` or `http.status`;
- `rdap.defensive` or `state: "ignored"` (likely the customer's own);
- the protected domain itself.

So the page says "not seen registered", never "available": a name can be registered with no
DNS, and a registry can reserve or block a name. The page tells the user to check availability
with their own registrar. AI names that are not among the permutations have not been through
a watch cycle at all; they are marked "not checked by the watch yet".

## Score

Each factor is 0 to 1; the score is out of 100.

| Factor           | Weight | How                                                                                                                                                                                                                                                                                                                     |
| ---------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Name             | 60     | 1.0 when the label reads the same as the brand once confusables fold (`0`→`o`, `1`/`i`→`l`, `rn`→`m`, `vv`→`w`, `cl`→`d`, Cyrillic and Greek lookalikes, accents), or is the brand under another TLD. 0.8 when it is the brand joined to a lure word. Otherwise the square of the Dice similarity on the folded labels. |
| TLD risk         | 30     | 1.0 for the brand's own TLD and `.com`; 0.8 for the 20 TLDs with the most phishing domains; 0.7 for the 20 with the highest phishing domain score; 0.3 for any other.                                                                                                                                                   |
| AI-invented name | 10     | 1.0 when an AI assistant gave the name. An AI name also bypasses the high-risk cut below, because real people are being sent to it.                                                                                                                                                                                     |

A candidate is high-risk when the score is at least 65, the label folds to the brand, or an AI
assistant named it. The short list is the top 10 high-risk names (score, then name). The rest
are counted, not listed. Each pick shows the reasons that earned it points, in words ("reads as
acme-corp (0 for o)"; "same TLD as your domain (.com)"; ".top is among the 20 TLDs with the
most phishing domains (May 2024 to April 2025)"; "brand plus the lure word "login""; "an AI
assistant named it as a site for your brand").

Why one name factor and not separate visual and combosquat factors: the first version added
Dice similarity and a combosquat bonus. On a preview with the real generator output,
`acme-corpid.com` (short word, high Dice, plus the bonus) scored 85 and pushed
`acme-c0rp.com` (75) off the top, and 86 of 133 names passed the cut. A combosquat now earns
only its combosquat strength, every lure word counts the same, and typos are damped by squaring
the similarity, so names that read as the brand lead the list.

### TLD data

`app/data/phishing-tlds.json`, from Interisle's Phishing Landscape 2025
(cybercrimeinfocenter.org, "Phishing Landscape 2025: Top-level Domains", May 1 2024 to
April 30 2025, read 2026-11-29). Two lists of 20: by phishing domain count, and by phishing
domain score (phishing domains per 10,000 domains in the TLD). The file carries the source and
period so the page can print them; refresh it yearly by hand.

### Combosquat words

The current generator words (`login`, `secure`, `support`, `verify`, `account`, `portal`, `my`,
`mail`, `help`, `id`) plus the ones feature #9 adds (`sso`, `okta`, `myapps`, `helpdesk`,
`servicedesk`, `ticket`, `vpn`, `hr`, `careers`, `jobs`, `recruit`, `onboarding`, `payroll`).
The advisor keeps its own copy in `services/advisor.js` instead of exporting `WORDS` from
`permute.js`, which #9 edits in parallel. Merge note: once #9 lands, the two lists can share one
export.

## Page

`GET /domains/:id/advisor`, signed-in owner only (404 otherwise, like the domain page). Ops
Center look: page head with the case number, a table of picks (rank, name with its Unicode form
for IDNs, score, reasons as a list), a form to paste AI names, and a footer with the TLD data
source, the "not seen registered is not available" caveat and the counts. A link from the
domain page header opens it. JSON for `accept: application/json` callers.

## Calls made here

- No live lookups; the page reads stored data only.
- Separate router file (`routes/advisor.js`) mounted in `app.js` with one line; the domain page
  gets one link. No model or schema changes.
- No "available" claim, no price, no registrar name, no outbound link.

## Not covered

- Availability and price: the user checks with their registrar.
- Registry rules: many registries refuse mixed-script IDNs, so some homoglyph picks cannot be
  registered by anyone. The page says so on IDN rows.
- Feature #13 storage: until it registers a source, only pasted AI names count.
