# Threat Watcher: Ops Center look, account and connectors, new sources (design)

Date: 2026-11-01. Builds on `2026-10-30-threat-watcher-v2-design.md` (the v2 spec,
"v2 spec" below) and `app/PRODUCT.md`. Where this document is silent, the v2 spec
holds. Where they disagree, this document wins for the parts it covers.

## 1. Intent

Three things the owner wants next, in one round:

1. **A look that feels like the operations room in a spy film** ("like the FBI or
   CIA in the movies"), with higher-quality fonts and a logo of our own instead of
   the generic shield.
2. **The account side of a real SaaS**: a Settings area where a customer edits their
   profile and sign-in, email that is actually sent, and **Connectors** that carry
   alerts to email, Slack, Teams, Discord and any webhook.
3. **More places to look for leaks**: Telegram channels and forum or leak-site links
   that the operator adds, plus a proper **WHOIS** view of every lookalike.

Why now: the watch works (Plans 1 and 2), but a customer is only told about a threat
if they open the dashboard, the leak index has no sources a customer would recognise,
and the interface still reads as a template. This round turns the engine into a
product someone would pay for and trust.

## 2. Decisions the owner made in this conversation

- **Look: "C. Ops Center"** (chosen from three mockups). Dark glass panels over a faint
  map grid, thin cyan lines, amber and red for alerts, squared techno headings
  (Chakra Petch), a Zulu (UTC) clock, case-style labels, a radar-sweep emblem.
- **Fonts must be higher quality.**
- **No generic logo.**
- **Telegram: "the admin can add links to channels in Telegram to watch."** The
  operator, not the customer, curates sources.
- **Forum sources** are added the same way.
- **WHOIS**: both the panel on every lookalike and the lookup page for any domain
  (confirmed after the builder check).
- **Leak speed**: a new Telegram or forum item becomes a mention right after the
  source read, not at the domain's next watch cycle.
- **Search**: customers can only search items that already match their own domains
  and terms; the search over everything is an admin tool.
- **Source links**: mentions from Telegram and web sources link to the exact post or
  page; onion mentions show the excerpt and date only, never the onion address.
- **Settings**: the customer can change their profile information and more; the
  owner added **Connectors**.
- **Order of work: redesign, then account and connectors, then sources.**

The owner was told, and accepted, one hard line: the app may look like a film's
agency, but it never uses the FBI, CIA or any government name, seal, badge, motto or
classification marking, and never suggests a government connection. That is both a
legal limit (US law restricts use of those names and insignia) and a trust issue for
customers.

## 3. Goals

1. Opening any page feels like a calm, serious ops room. A first-time visitor would
   not guess "AI template" or "video game".
2. Every page renders in fonts served by the app itself, crisp at every size, with no
   request to Google.
3. A customer edits their profile, changes their email (re-verified) and password,
   deletes their account, and chooses where alerts go, without contacting support.
4. A high or critical event reaches the customer's chosen connectors within about a
   minute of the cycle that found it; medium and low arrive in one daily digest.
5. The operator adds a Telegram channel or forum link in the admin page and, within
   the next read, matching posts appear as leak mentions for the right customers.
6. Every lookalike has a WHOIS panel with the registrar's abuse contact, the key dates
   and the raw record; any domain can be looked up on demand.

## 4. Non-goals (not in this round)

- Private Telegram channels, invite links (`t.me/+…`) or anything that needs a
  Telegram account signed into the server.
- Jira, PagerDuty, SMS or phone alerts.
- Teams, roles or multiple users per customer account. The only role added is the
  operator's admin flag.
- Billing, plans, usage limits beyond the existing `MAX_DOMAINS_PER_ACCOUNT`.
- Takedown submission. WHOIS shows the abuse contact; sending the request stays manual.
- Deleting the legacy `backend/` and `frontend/` apps (still pending from the old
  Plan 3; separate task).
- A light theme. An ops room is dark by design. (Builder's note: the current light
  tokens are removed, not kept half-working.)

## 5. Anti-goals (failure even if it "works")

- It looks like a game: scanlines, flicker, fake typing, glitch text, a looping radar
  animation, neon glow on everything, unreadable techno type in sentences.
- It looks like a real agency: any seal, eagle, badge, "Department", "Bureau",
  "Agency", "Federal", "TOP SECRET", "CLASSIFIED" or similar marking.
- An alert fires twice for the same change, or a broken connector fails silently.
- A customer-supplied webhook URL lets the server reach internal addresses (SSRF).
- "Send test" or the WHOIS box becomes a way to spam or scan third parties.
- A customer can see the source list, another customer's mentions, or the admin page.
- Severity again depends on color alone, or contrast drops below WCAG 2.2 AA.

## 6. The shape of the work

### 6.1 Part one: the Ops Center look

**Tokens and surfaces.** One dark theme. Page background near-black blue
(`#05080d` family) with a faint 24 px map grid (1 px lines at very low contrast, on the
page background only, never under text inside panels). Panels are opaque enough that
their text contrast is computed against the panel colour, not the grid. Thin cyan
hairlines (`#12384a` family) for borders, a brighter cyan (`#4fc3e8` family) for
active elements and links. Amber for high, red for critical, a muted cyan-grey for
medium and low. Every text and severity colour pair is measured to WCAG 2.2 AA
(4.5:1 text, 3:1 non-text) and the ratios are written next to the tokens, as the
current stylesheet already does. Severity stays a word in its colour (from the last
polish); the dot marker may become a small triangle or diamond glyph.

**Corner brackets** mark the main panel of a page (the sightings table, the events
feed), not every panel. Thin lines, no glow.

**Type.**

- Headings, labels, buttons, tabs, nav: **Chakra Petch** (600/700), uppercase only for
  short labels and buttons, with letter spacing of 0.06 to 0.12 em.
- Data (domains, IPs, times, hashes): **JetBrains Mono** (400/500/700).
- Sentences, excerpts, findings, help text: a readable sans. Builder's call between
  **IBM Plex Sans** (already in use) and **Barlow**; the choice is the one that sits
  better next to Chakra Petch at 13 to 14 px. Techno type never sets body sentences.
- Minimum text size 12 px; table headers no smaller than 12 px.

**Fonts are self-hosted.** WOFF2 files are vendored under `app/src/public/fonts/`
with their OFL licence files, declared with `@font-face` and `font-display: swap`,
the two most-used faces preloaded in `<head>`. The Google Fonts link and its CSP
allowances (`style-src fonts.googleapis.com`, `font-src fonts.gstatic.com`) are
removed. Subsetting to Latin is the builder's call. A script or README note records
where the files came from (for example the `@fontsource` packages) so they can be
refreshed.

**Emblem.** A custom radar-sweep mark: a ring, an inner ring, cross ticks, a sweep
line and one amber contact dot, as in mockup C, refined to read at 16 px. Delivered as
an inline SVG partial (sidebar, sign-in, emails) and an SVG favicon. It must not
resemble any real agency seal. A wordmark "THREAT WATCHER" in Chakra Petch sits
beside it, with the line "OPS // LIVE" under it in the mono face.

**Live elements.**

- A Zulu clock in the top bar (`HH:MM Z`, updated each minute by the existing client
  script; static under reduced motion is fine since it only changes text).
- Domains carry a case label: "TARGET 01" by their order on the Domains page, plus a
  short file number derived from the domain id (for example `TW-1A2B`). Shown on the
  domain page head and the domains list, never as the only identifier.
- Events that arrived since the customer's last visit get a brief highlight on load
  (one 600 ms fade of a cyan wash), then sit still. Nothing loops.

**Copy voice.** Short, procedural, film-agency flavoured but plain: "Track",
"Open file", "Contact", "Stand down" are allowed where they stay clear; when a film
word would confuse ("Neutralise"), use the plain word. Every action keeps an
accessible name that says what it does ("Dismiss acme-corp-login.com").

**What stays from the last polish:** worst-first ordering, the default tab, severity
as a word, the phone layout (sidebar becomes a top bar, rows stack), focus rings,
skip link, ARIA tabs, failure-aware row actions, `PRODUCT.md` principles. `PRODUCT.md`
is updated: the brand personality becomes "film ops room, credible not theatrical"
and the anti-references gain section 5's lists.

### 6.2 Part two: Settings and profile

A **Settings** area replaces the "Soon" items in the sidebar: **Profile**,
**Sign-in**, **Connectors**, **Account**. Pages are server-rendered forms with the
existing origin check, rate limits and zod validation.

**User model additions:** `name`, `company`, `jobTitle` (each optional, trimmed,
at most 80 characters), `timezone` (IANA name, validated against
`Intl.supportedValuesOf("timeZone")`, default `UTC`), `pendingEmail`,
`emailChangeTokenHash`, `emailChangeExpiresAt`, `lastSeenAt` (for the "new since your
last visit" highlight; updated at most once a minute).

- **Profile:** name, company, job title, time zone. Times stay shown in UTC across the
  app (the product principle); the time zone drives the digest hour and is shown next
  to UTC in Settings.
- **Sign-in: change email.** The customer enters a new address and their current
  password. The app stores `pendingEmail`, emails a confirmation link (24 h) to the
  new address and a notice to the old one ("someone asked to change the sign-in email;
  if it was not you, change your password"). The change applies only when the link is
  opened; the session version is bumped so other sessions sign out. An address already
  used by another account gets the same neutral response as success (no enumeration;
  the other account's owner gets the same "someone tried to use your address" mail as
  sign-up does today).
- **Sign-in: change password.** Current password plus new (10 to 128 characters, as
  sign-up). Bumps the session version and re-issues the current session, so every
  other device signs out and this one stays in.
- **Account: delete.** The customer types their email to confirm. Deletes the user,
  their domains, sightings, events, mentions and connectors, then signs out. A
  confirmation email goes to the address afterwards.

### 6.3 Part two: email and connectors

**Email sending.** `nodemailer` (one new dependency) with `SMTP_URL`, plus
`MAIL_FROM` (required when `SMTP_URL` is set). Without `SMTP_URL` the current
log-only behaviour stays (and the existing test that pins it keeps passing). Every
message has a plain-text part and a simple HTML part using the emblem and the Ops
Center colours; HTML is inline-styled and readable with images off. The v2 spec 7.5
rules on email apply unchanged (verified address only, `List-Unsubscribe` headers,
README note on SPF/DKIM, no tokens in production logs).

Messages: verify email, password reset, email-change confirmation, email-change
notice to the old address, password-changed notice, account-deleted notice, alert,
daily digest, connector test.

**Connectors.** A new `connectors` collection:
`{ userId, kind: email|slack|teams|discord|webhook, name, url (not for email),
secret (webhook only), minSeverity, mode: standard|everything-immediately, enabled,
verifiedAt, lastDeliveredAt, lastError, lastErrorAt }`.

- Every account starts with one **email** connector (the verified address,
  `minSeverity: high`, standard mode). It can be turned off but not deleted.
- **Slack, Teams:** formats and limits exactly as v2 spec 7.5.
- **Discord:** a channel webhook (`https://discord.com/api/webhooks/…` or
  `discordapp.com`), JSON with `content` plus up to 10 embeds, each embed's
  description under 4 096 characters; respects `429` with `retry_after`.
- **Generic webhook:** POST of a JSON document
  `{ version: 1, account, domain, events: [...] }` to any `https://` URL. Signed with
  HMAC-SHA256 over the raw body using a per-connector secret the app generates and
  shows once; header `X-ThreatWatcher-Signature: sha256=<hex>` plus
  `X-ThreatWatcher-Timestamp`. Documented on the Connectors page with a 10-line
  verification example.
- **SSRF:** every outbound connector request goes through the same guard as page
  fetches (`http.js`: resolve, refuse private and reserved addresses, pin the
  connection to the vetted IP). Slack and Discord URLs must also match their known
  hostnames; Teams accepts any `https://` host per v2 spec 7.5; the generic webhook
  accepts any public `https://` host. No redirects are followed for webhooks.
- **Secrets:** URLs and the webhook secret are masked after save (last 4 characters),
  never logged, never rendered back in full. (Encrypting them at rest is a later
  improvement; the HIBP key is stored the same way today.)
- **Send test** on each connector, rate limited to 5 per connector per hour, sends a
  fixed sample alert and sets `verifiedAt` on success or `lastError` on failure.
- **Delivery** follows v2 spec 7.5 exactly (idempotent via `events.alertedAt`, high
  and critical within a minute, medium and low in a daily digest at 08:00 in the
  customer's time zone, grouping per domain per 5 minutes, re-notify limits, one
  immediate retry, failures recorded on the connector). One sender module with one
  formatter per kind. `alertedAt` is per event, so a delivery is counted as done when
  every enabled connector that wants that event has succeeded or failed once; a
  connector's failure never blocks the others.

**Connectors page** shows each connector as a row: kind, name, masked target, lowest
severity, mode, on/off, last delivery or last error with its time, Send test, Remove.
Adding Slack, Teams or Discord shows the three or four clicks to create the webhook
on that platform.

### 6.4 Part three: admin and sources

**Admin.** `ADMIN_EMAILS` in `.env` (comma-separated). A signed-in, verified user
whose email is in that list sees an **Admin** item in the sidebar and can open
`/admin/*`; everyone else gets 404 on those routes (not 403, so the area is not
advertised). No admin can see another customer's domains or mentions through the
admin pages; the admin pages are about sources only.

**Sources page** (`/admin/sources`): add a link, see the list, enable or disable,
delete, and see health per source: kind, last read, items found on the last read,
total items kept, last error and when. The kind is detected from the link:

- `https://t.me/<name>` or `t.me/s/<name>` → **telegram** (public channel)
- `*.onion` → **onion** (read by the existing Tor crawler, unchanged in behaviour)
- any other `https://` link → **web** (a forum thread list, a paste site, a leak blog)

`t.me/+…` and `t.me/joinchat/…` links are refused with the message "Private
channels need a signed-in Telegram account, which this version does not use."

The existing `darkweb_sources` collection is extended with `kind`, `lastItems`,
`lastError`, `lastErrorAt`; the existing `darkweb_pages` collection keeps every item
(its 90-day expiry stays) with a `sourceKind` field. Builder's call whether to rename
the collections; if renamed, migrate the existing rows.

**Telegram reader.** Reads `https://t.me/s/<name>`, Telegram's public web preview of
a channel, which needs no account, phone number or API key. Parses each post (post
id, date, text, link `https://t.me/<name>/<id>`), stores new posts as items. One read
per channel every 30 minutes (with jitter), through a token bucket in `providers.js`,
a clear User-Agent, and back-off on `429`. A channel that returns no posts or a
"channel not found" page marks the source with an error, not a crash. Only the recent
posts the preview shows are read; there is no back-fill of history.

**Web reader.** Fetches the link through the SSRF-guarded page fetch (`http.js`)
every 60 minutes, stores the page text (and, for a page that lists threads, the
linked thread pages on the same host, capped at 20 per read; builder's call on the
link-following rule). Respects `robots.txt` disallow for the exact path.

**Where it runs.** In the app process, as a second scheduled job next to the watch
scheduler: every few minutes it claims sources that are due (atomic claim, like
domains) and reads them, concurrency 2. Onion sources stay with the Python Tor crawler
on its hourly timer.

**Matching, right after each read (owner's decision).** After a source read stores
new items, the source job matches those items, and only those, against every
watched domain's terms (the same `termRegex`, excerpt, severity and re-raise rules as
the leak step), upserts mentions on the existing unique `{domainId, sourceRef}` index
and writes `leak_mention` events, which then flow to connectors like any other event.
A domain still in its baseline (`baselineDoneAt` null) gets mentions tagged
`baseline` with no alerts, as its first cycle would. The cycle's own leak step keeps
running for HIBP and for onion items written by the Python crawler; because the
upsert is keyed on `{domainId, sourceRef}` and an unchanged excerpt raises nothing,
the two paths cannot double-count. `mentions.source` gains `telegram` and `web`.

**Leaks page.** The dark-web page becomes **Leaks**: open mentions across the
customer's domains with a filter by source (Telegram, forums, onion, breaches).

- **Source links (owner's decision):** Telegram and web mentions link to the exact
  post or page. Onion mentions show excerpt, date and "onion source" only; the onion
  address never reaches a customer page, email or webhook.
- **Search (owner's decision):** the customer's search box only searches items that
  already match one of their own domains or terms (their mentions' excerpts and the
  matched items behind them). The full-text search over every stored item moves to
  `/admin/search`, admin only. No customer page lists sources or shows another
  customer's data; a test pins each of these.

### 6.5 Part three: WHOIS

- `lookupRdap` is extended to keep: the registrar's **abuse email and phone** (the
  registrar entity's `abuse` role vCard), **registrant organisation and country** when
  not redacted, `expiration` and `last changed` dates, **status** codes, name servers,
  and the raw RDAP JSON (capped at 32 KB).
- **Fallback to classic WHOIS** (TCP port 43) when a TLD has no RDAP service: ask
  `whois.iana.org` for the TLD's WHOIS server (cached 7 days), query it, parse the
  common fields with tolerant regexes, keep the raw text (capped at 32 KB). One
  socket, 10 s timeout, a token bucket per WHOIS server.
- Stored on the sighting as `whois: { source: rdap|whois, fetchedAt, registrar,
abuseEmail, abusePhone, registrantOrg, registrantCountry, createdAt, updatedAt,
expiresAt, nameServers, status, raw }`. Refreshed with the existing RDAP rules
  (first resolve, then monthly), and on demand from the WHOIS panel (at most once per
  hour per lookalike).
- **WHOIS panel** on each lookalike row (an expandable row or a side panel; builder's
  call), with a "copy abuse email" button and the raw record collapsed.
- **Fresh registration marker**: a "registered < 7 days" chip on any lookalike whose
  creation date is within 7 days; it also adds one severity step, consistent with the
  v2 spec's ladder, only for `new_lookalike` and `dns_live`.
- **WHOIS lookup** page (`/whois?q=`): any domain, for signed-in verified users, rate
  limited to 30 lookups per user per hour, results cached 6 hours across users. Input
  must be a valid registrable domain; IPs and URLs are refused.

## 7. Constraints

- Everything in the v2 spec section 6 (Node 22+, one process, MongoDB only,
  CommonJS with `checkJs`, `node --test`, the four gates, prettier excluding `.ejs`).
- New runtime dependencies allowed: `nodemailer`. Anything else needs a reason in the
  plan (fonts are vendored files, not a dependency).
- CSP stays strict; removing Google Fonts tightens it. No new third-party origins.
- WCAG 2.2 AA, keyboard use of every new control, severity never by colour alone.
- No agency names or insignia (section 2).
- Tests stay hermetic: no real Telegram, SMTP, Slack, Discord or WHOIS calls in the
  suite; every network client takes an injectable fetch or socket.

## 8. Left to the builder

- Body sans choice (Plex Sans or Barlow), exact token values (within the AA rule),
  glyph shape for severity, grid opacity.
- Collection names for sources and items.
- The web reader's link-following rule.
- Expandable row versus side panel for WHOIS.
- Email HTML layout.
- How the "new since last visit" highlight decides "since".

## 8a. Calls made after the builder check (author's calls, not the owner's)

- **Delivery is tracked per connector, not per event.** One event can go to an
  immediate connector and a digest connector, so a `deliveries` record
  `{ eventId, connectorId, status, at, error }` (unique on event and connector)
  replaces the single `events.alertedAt` as the idempotency key. `alertedAt` stays as
  "every wanting connector has a delivery record" for the dashboard.
- **No back-fill on first deploy.** When delivery ships, existing events are marked
  delivered without sending, so the first run does not mail the whole history.
- **Connectors need a verified account**, and an account has at most 10 connectors.
  With "Send test" limited to 5 per connector per hour, that caps what one account
  can send to third parties.
- **Account deletion asks for the password** as well as the typed email.
- **"TARGET 01" numbering follows creation order** (`createdAt` ascending), so a
  domain keeps its number when others are added; removing one leaves a gap.

## 9. Plan of record

Three plans, executed in order, each ending green on all four gates with a live boot:

1. **Ops Center** (section 6.1): tokens, self-hosted fonts, emblem and favicon,
   shell and every existing page restyled, Zulu clock, case labels, highlight,
   `PRODUCT.md` update, light theme removed, CSP tightened.
2. **Account and connectors** (6.2, 6.3): user fields, Settings pages, email change,
   password change, delete, nodemailer and templates, connectors model and page,
   formatters, SSRF guard reuse, delivery and digest scheduler.
3. **Sources and WHOIS** (6.4, 6.5): admin flag and pages, sources model changes,
   Telegram and web readers, source scheduler, Leaks page, RDAP extension, port-43
   fallback, WHOIS panel and lookup page, fresh-registration marker.
