# Triage rules and learning from ratings — design (2026-11-29)

Feature #7 in `2026-11-29-feature-research.md`. False positives and weeks of tuning are the
top complaint about brand-protection tools. This feature gives the customer four levers, all
in `app/`, all explainable, none using an LLM.

## What gets built

1. **Ratings.** Confirm or dismiss a sighting, with a reason. One rating per sighting; a new
   one replaces the old, "clear" removes it.
   - Confirm reasons: `phishing`, `brand_abuse`, `mail_fraud`, `other_threat`.
   - Dismiss reasons: `partner`, `vendor` (shown as "Our marketing or ad firm"), `owned`,
     `defensive`, `unrelated`, `parked`, `other`.
   - Dismiss sets the sighting's existing `state: "dismissed"` and `dismissedAtSeverity`, the
     same as the plain Dismiss on the domain page, so the diff's "reopen when it gets worse"
     rule keeps working. Confirm leaves the state `open` (or reopens a hidden one).
   - The rating stores a snapshot of the sighting's features at rating time, so the model is
     reproducible after the sighting changes or is deleted.
2. **Rules.** "Never alert on …" rules, per customer, for all domains or one:
   - `registrar`: RDAP registrar, compared after lower-casing and dropping `.` and `,`.
   - `nameserver`: any NS (DNS or RDAP) equal to the value or under it (`cloudflare.com`
     matches `ada.ns.cloudflare.com`).
   - `mx`: any MX exchange equal to the value or under it.
   - `ip`: any A record equal to the IP or inside the CIDR.
   - Shortcuts on the page fill in the customer's own registrar and name servers from
     `Domain.ownRdap`.
   - **Preview** before saving: every past sighting (any state) the rule matches, the events
     that would not have fired, and a warning when it matches a sighting the customer
     confirmed as a threat.
3. **Owned and partner lists.** Paste or load a file: one domain per line, or CSV
   `domain,kind` (kind `owned` or `partner`); `#` comments, blank lines, URLs, `*.` prefixes
   and a header row are tolerated; IDNs are stored as punycode. A lookalike equal to a listed
   name, or under it, is hidden. Capped by the app's 100 kB form limit (about 4,000 names).
4. **Model.** Per customer, L2-regularised logistic regression in plain JS over 16 structured
   features in [0, 1] (name similarity, IDN, contains brand, resolves, MX, parked, CDN,
   certificate, page live, password form, brand on page, page similarity, registered within
   30 days of first sight, same registrar as you, shares your name servers, URL classifier
   score). Labels: confirmed = 1, dismissed = 0, with balanced class weights. Retrained after
   each rating from the latest 2,000 ratings. Trains once there are 10 ratings with at least
   3 of each kind. The page shows the score and the contribution of each feature
   (weight × value) to the log-odds, the starting point with no signals, and what the model
   learned overall (the weights) with how many of the customer's own ratings it agrees with.

## How hiding works

- Hidden = existing `state: "ignored"` plus a new `Sighting.suppressed` subdocument
  `{ by: "rule"|"owned"|"partner", ruleId, value, at }`. It lands in the Ignored tab and the
  diff already raises no events for ignored sightings.
- `applyTriage(domain, { upserts, events })` runs in the watch cycle right after `diffDomain`.
  It hides matching **open** sightings and drops their events. It never touches a sighting
  the customer dismissed, ignored or confirmed, and never re-hides one the customer reopened
  (`suppressed` set but state `open`).
- Saving a rule or importing a list hides the matching open sightings at once. Deleting a
  rule or list entry reopens the sightings it hid (no events are raised for them).

## Calls made here (no owner decision needed)

- **The model advises; it never hides.** It sorts the triage queue (likeliest threat first)
  and tags rows "likely threat" (≥ 0.8) or "suggest dismiss" (≤ 0.2). A missed lookalike
  costs more than a noisy one; auto-hiding below a threshold can be a later switch.
- **A tag needs a present signal pushing that way.** A signal the customer has never rated
  has weight 0, so a sighting made only of such signals scores at the starting point. It gets
  no "suggest dismiss" or "likely threat" tag, and its "Why" says none of the learned signals
  are present. Contributions under 0.01 are not listed.
- **Feature values stay in [0, 1] without standardising**, so a weight reads directly as
  "what this signal is worth when present". Contributions are relative to a sighting with no
  signals at all (the bias), which is easy to say in a sentence.
- **Training fit, not cross-validation,** is shown as "agrees with N of your M ratings". It is
  labelled as fit on the customer's own ratings, not a measured false-positive rate.
- The research row's "our agency" reason is labelled "Our marketing or ad firm": the guard
  test `tests/agency-words.test.js` bans the word in views.
- The domain page keeps its plain Dismiss and Ignore; ratings with reasons live on the new
  Triage page so this branch does not edit `domain.ejs`, which other features change.
- Mongoose pinned to 8.24.11 (GHSA-gg4r-jv3p-qx3c), the same pin the f01 session uses, so the
  audit gate is green and the lockfiles merge.

## Data

New collections: `ratings`, `triagerules`, `listeddomains`, `triagemodels`, each with
`userId` and listed in `ownedModels()` so account deletion removes them. One new field on
`sightings`: `suppressed`.

## Not in scope

Organisations and shared rules across customers (MSP console, #25); feeding ratings into
severity; any network call.
