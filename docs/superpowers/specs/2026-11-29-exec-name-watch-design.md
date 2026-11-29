# Executive name watch: design (feature #31)

Date: 2026-11-29. Branch `claude/f31-exec-watch-22739f`, cut from `features-base`.
Row 31 of `2026-11-29-feature-research.md`: VIP names in new registrations, certificates and
leak mentions; opt-in with consent; personal data under Quebec Law 25.

## What it does

A customer adds the people they want watched (usually executives) under Settings, People.
Each person needs a consent record before anything runs. A people-watch job then looks for the
person's name in four places and stores what it finds as matches:

| Source         | Where the names come from                                                                                                                                                                             |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `registration` | Domains built from the name (`jeantremblay.com`, `jean-tremblay.ca`, `tremblayjean.net`, `jeantremblay-acme.com`), checked in DNS like dnstwist candidates. A name that resolves is registered.       |
| `lookalike`    | The account's own lookalike sightings (dnstwist candidates and certificate names the main watch cycle stored) whose name contains the person's name.                                                  |
| `certificate`  | Certificate Transparency search for the compact name (same `fetchCertificates` as the main cycle: Cert Spotter with a key, crt.sh otherwise), then names on those certificates that match the person. |
| `leak`         | Crawled dark-web pages (`darkweb_pages`) newer than the last run whose text contains the name.                                                                                                        |

The main watch cycle (`services/watch/cycle.js`) is not changed. The job reads what the cycle
already stored and runs its own searches.

## Consent (opt-in)

Nothing is watched until a person is added with a consent record. `WatchedPerson.consent`:

- `givenBy`: who consented (the person, or someone authorised to act for them), up to 80 characters;
- `givenAt`: the date they consented (not in the future);
- `scope`: the sources they agreed to, a non-empty subset of the four above. The job only searches
  sources in scope;
- `noticeVersion`: the privacy notice version they were shown (`2026-11-29`);
- `reference`: optional, up to 120 characters, where the signed or emailed consent is kept;
- `recordedBy`, `recordedAt`: the account and time the record was entered.

The add form also requires a tick: "This person read the privacy notice and agreed".

Removing a person deletes the person and every stored match at once (`deleteMany` on
`person_matches` by `personId`). Account deletion removes both collections too.

## Minimum data

Stored per person: first name, last name, up to three other names (a nickname, a maiden name),
a "common name" flag, the consent record and run bookkeeping. No email, phone, title, photo or
date of birth. The normalised variants are recomputed on every run, never stored.

Stored per match: source, the matched domain or page reference, which variant matched, whether
the account's brand also appeared, a short excerpt for leaks (160 characters around the name),
severity, first and last seen. No page body.

## Retention

- A match is kept for 180 days after it was last seen (`expiresAt`, with a MongoDB TTL index and
  an explicit purge in the job, so it holds even if the TTL monitor lags).
- The purge also removes matches whose person no longer exists (a crash between the two deletes).
- The person record is kept until it is removed or the account is deleted.

## Names in logs

Log lines from the job carry the person's id and counts, never a name. Error messages from
providers are scrubbed with `redactNames()` before logging, because a search URL can carry the
compact name. A test runs the job with a capturing logger and fails if any variant shows up.
Request logs never see names: names travel only in POST bodies, and routes use ids.

## Matching

`services/people/names.js` is pure:

- `fold()`: Unicode NFKD, strip combining marks, map `ß æ œ ø ł đ ð þ` to ASCII, lowercase.
- `spellKey()`: on each word, `ph` to `f`, then collapse doubled letters, so `Mohammed` and
  `Mohamed`, `Philippe` and `Filipe`, `Anne` and `Ane` meet.
- A small table of first-name equivalents (`mike`/`michael`, `bob`/`robert`, `alex`/`alexandre`/
  `alexander`, `mohamed`/`muhammad`, `catherine`/`katherine`, ...).
- Text variants: `first last`, `first m last` (middle initial), `last, first`, and `f last` / `f. last`
  (initial). Domain variants: `firstlast`, `lastfirst`, `flast`, with any of `-`, `.`, `_` or
  nothing between.

A person is **common** when the user ticks it or when both the first name and the last name are
in the vendored lists (`data/people/common-names.json`: frequent surnames in Quebec, Canada,
France and worldwide; frequent first names), or the compact full name is shorter than 8 letters.

Flood controls:

1. A common name, and any initial-only variant, only counts when the account's brand appears too
   (a domain label containing one of the account's domain labels or terms, or for leaks, the brand
   on the same page). Without the brand it is dropped, not stored.
2. Registration candidates for a common name are only the brand combinations.
3. Full-name substring matches inside a domain label need at least 8 letters; shorter variants need
   label token boundaries.
4. At most 25 new matches per person per run. Past that the run stops storing, sets
   `lastRun.capped`, and the page asks the user to tick "common name" or add context.
5. The first run is a baseline: matches are stored with `baseline: true`.

Severity: `high` when the brand also appears; `medium` otherwise (a bare-name registration can be
the person's own site); `critical` when a leak page shows the name and the brand next to a
password or credential keyword (English or French). The People page lets the user dismiss a match.

## Alerts

Matches live in `person_matches` with `alertedAt: null`. They do not go into the shared `events`
collection: `Event.domainId` is required and events have no retention, so names would outlive
the 180 days. The alert delivery job (Plan 2 Task 5, on `account-connectors`) can read
`PersonMatch.find({ alertedAt: null, baseline: false })` when the branches meet. Until then the
People page lists them.

## Schedule

`services/people/scheduler.js` ticks every 5 minutes, claims people whose `nextRunAt` is due
(claim expires after 20 minutes) and runs one at a time per tick slot (concurrency 2). Interval is
`WATCH_INTERVAL_HOURS` (default 6). The purge runs on every tick. `server.js` starts and stops it.

## Privacy notice

Shown in English and French on the People page and at `/settings/people/notice` (printable, to
hand to the person). It says what is collected, why, which sources are searched, that the name is
sent as a search term to public certificate search services and DNS resolvers that may be outside
Quebec, the 180-day retention, and how to withdraw consent, see or correct the data (ask the
account holder, who removes or edits the person). It does not claim compliance.

## UI

Settings gets a People tab: the notice, the list of watched people with consent summary, last run,
match counts and the latest matches, an add form, and a remove button with a confirm step.
Ops Center look, existing `tw-*` classes only, no new colour tokens.

## Calls made here (no owner round needed)

- Separate job instead of a step in `cycle.js`, to keep the shared cycle untouched.
- 180 days retention; 25 new matches per person per run; three other names at most; 20 people per
  account.
- No account-level switch: adding a person with consent is the opt-in.
- Excerpts kept for leaks only, 160 characters.

## Shared files touched

`app/src/app.js` (one mount), `app/src/server.js` (start/stop the scheduler),
`app/src/services/account.js` (`ownedModels` adds two models),
`app/src/views/settings/_nav.ejs` (one tab), `app/README.md` (two layout lines),
`app/package.json`, `backend/package.json` and `package-lock.json` (mongoose 8.24.11, same pin
as f01/f07). `models/index.js` is not touched: the two models are required directly.

## Checked by hand

The People page was rendered on a local in-memory instance (no scheduler, no outside calls).
That check found and fixed three things: consent boxes were pre-ticked (now unticked, since
consent must be given, not assumed), auto-detected common names had no chip, and matches seen at
the same time were not ordered worst first.

## Not verified

- Live Cert Spotter and crt.sh behaviour for a person-name label: tests use stubs only. Cert
  Spotter expects a domain, so with an API key set it will likely refuse the bare label and the
  code falls back to crt.sh; confirm on the first live run.
- Mongo regex prefilter on accented names relies on explicit accent classes, not on MongoDB
  case-folding of non-ASCII letters.
- The privacy notice wording is not legal advice; the customer's person in charge of personal
  information should review it before use.
- The account deletion page text does not list watched people yet (the deletion itself does
  remove them); left alone to avoid a conflict in a shared view.
