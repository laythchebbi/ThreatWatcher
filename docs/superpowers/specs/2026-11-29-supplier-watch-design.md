# Supplier lookalike watch — design (2026-11-29)

Feature #8 of `2026-11-29-feature-research.md`. The customer lists key suppliers' domains.
The same watch cycle looks for lookalikes of them, and their alerts go to a finance contact
set in Settings, apart from the customer's own alerts. Invoice fraud through a supplier
lookalike ("our bank details changed") is the BEC pattern this targets.

## What gets built

1. **Domain kind.** `Domain.kind` is `"own"` (default, so every existing row stays own) or
   `"supplier"`. `Domain.supplierName` is an optional label (at most 80 characters) shown in
   the list and in the alert mail.
2. **Supplier domains are never the customer's own domains.**
   - No case number: `ensureTargets` skips them, the add route never calls `nextTarget`, and
     pages show `SUPPLIER // TW-xxxx` instead of `TARGET nn // TW-xxxx`.
   - No email posture and no leak sources in the watch cycle. The supplier's SPF or DMARC is
     not the customer's to fix, and leak terms belong to the customer's brand.
   - The domain page hides the posture panel and the leak and HIBP settings for a supplier.
   - `/domains`, its "N of M" limit and the dashboard (counts, worst lookalike, event feed,
     last watched) cover own domains only.
3. **Suppliers page** at `/suppliers` (sidebar, Watch section): add a supplier domain with an
   optional name, list them with open lookalike counts and last/next watch, remove one. The
   detail view is the normal domain page. At most 10 suppliers per account
   (`MAX_SUPPLIERS`, a constant in `services/suppliers/index.js`), counted apart from
   `MAX_DOMAINS_PER_ACCOUNT`. A domain cannot be both own and supplier for one account (the
   existing unique index on `{ userId, name }` already says so; the page explains it).
4. **Finance contact** at `/settings/finance`: `User.financeContact { email, name, setAt,
lastSentAt, lastError, lastErrorAt }`. Saving sends one notice to the new address saying
   who set it and what it will get. Clearing the email stops supplier mail.
5. **Alert routing.** The cycle tags every event of a supplier domain with
   `Event.audience = "finance"`. A 60-second in-process job (`services/suppliers/alerts.js`)
   handles those events and only those:
   - baseline events, events older than 7 days and `low` events are marked handled
     (`alertedAt`, `financeAlert.status = "skipped"`) without mail;
   - the rest are grouped per account into one mail per tick to the finance contact
     (at most 20 listed, then "and N more"), then marked `sent`;
   - with no finance contact the events are held (no mail, `alertedAt` stays empty) and the
     Suppliers page warns; held events past 7 days are skipped like any other;
   - a failed send records `financeAlert.error` and `attempts`, and the contact's
     `lastError`; the event is retried next tick and marked `failed` after 5 attempts.
   - The mail defangs every lookalike (`acme-paper[.]com`) so clients do not turn it into a
     link, and tells finance staff to confirm any change of bank details by calling the
     supplier on a number already on file.

## Calls made here

- Threshold `medium` and up. `new_lookalike` alone is `low` (registered, not live); DNS, MX,
  certificate and page events are `medium` or higher, and MX is the invoice-fraud signal.
- Notice to the finance contact on save, not a double opt-in. Accounts are already
  email-verified and the mail is a fixed template, so the address cannot be used to send
  arbitrary text. A confirm link can come later if abuse shows up.
- At-least-once delivery: the job sends, then marks. A crash between the two resends one
  mail. The app is one process and the job never overlaps itself.
- The finance address is validated by zod `.email()`, which refuses quotes, `;` and `<>`,
  so the nodemailer addressparser advisories (GHSA-8c8m-p3m8-cjg8, GHSA-m943-m63m-w62w,
  GHSA-85x2-q946-cp5h, moderate) cannot be reached through it.
- Suppliers keep brand terms out of the UI: the cycle still uses the domain label for page
  matching, which is what lookalike detection needs.

## Merge notes for other branches

- The connectors delivery job (Plan 2 Task 7 on `account-connectors`) loads events with
  `alertedAt: null`. It must add `audience: { $ne: "finance" }` to that query, or customers'
  own connectors would get supplier alerts in the window before this job marks them. Its
  first-run back-fill (`updateMany({ alertedAt: null }, …)`) needs the same filter, or it
  marks held supplier events as delivered and they are never mailed.
- The dashboard and `/domains` now filter `kind` and `audience`; a branch that edits the same
  queries should keep those filters when it resolves the conflict.
- Any feature that treats a domain as the customer's own (own-domain integrity, posture
  reports, block lists that must never block "own or partner domains", scheduled reports)
  should filter `kind: { $ne: "supplier" }`. Block-list guards should treat supplier
  domains as partner domains.

## Out of scope

- Sending supplier alerts to connectors (Slack, Teams) — needs Plan 2 Task 5 onward.
- Several finance contacts, per-supplier contacts, digests.
- Import of a supplier list from CSV (feature #7 covers imports).
