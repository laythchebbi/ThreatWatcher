# Clone beacon — design (feature #21)

Date: 2026-11-29. Row 21 of `2026-11-29-feature-research.md`. Size S. Branch
`claude/f21-clone-beacon-9f824c`, cut from `features-base`.

## What it does

Each protected domain can get a beacon: a per-domain random token and a list of hosts
where the customer's real login pages live. The customer puts one of three snippets on
those pages. Every load of the snippet is a request to Threat Watcher. When the request
says it came from a host that is not on the allowed list, the app opens a sighting for
that host (severity critical) and records a `clone_beacon` event, which is the unit
alerts are sent for. A copied login page that keeps the snippet therefore reports its own
host the first time someone opens it.

This catches copies made with site downloaders and reverse-proxy phishing kits that pass
third-party resources through unchanged. It does not replace the watch cycle; it adds a
signal the cycle cannot see (clones on hosts that look nothing like the brand, such as
`something.pages.dev`).

## Not for the Microsoft 365 / Entra sign-in page

Checked on Microsoft Learn on 2026-11-29
(`learn.microsoft.com/entra/fundamentals/reference-company-branding-css-template` and
`how-to-customize-branding`):

- Tenants created after 5 January 2026 have no custom CSS in company branding.
- After 21 July 2026, tenants created before 6 January 2026 that do not already use
  custom CSS cannot configure it.
- Layout and positioning properties are being deprecated globally, and Microsoft states
  custom CSS will later be retired entirely.
- The External ID modern-experience preview (from 7 December 2026) does not honour
  custom CSS.

So the setup page says the beacon is for login pages the customer hosts itself (their
own portal, VPN or Citrix page, an Okta or other IdP page that allows custom HTML), and
not for the Microsoft sign-in page.

## Data

New collections only (no field added to shared models):

- `beacons` (`models/beacon.js`): `userId`, `domainId` (unique), `token` (unique, 24
  random bytes base64url, 32 characters), `allowedHosts` (array, at most 50), `rotatedAt`,
  `stats { allowed, noReferrer, local, benign, foreign, lastAllowedAt, lastNoReferrerAt,
lastForeignAt }`, `newHosts { day, count, floodAlertedAt }`.
  The token is not a secret: it sits in the customer's public HTML. It only identifies
  the beacon, so it is stored as is and the page can show the snippet again.
- `beaconhits` (`models/beaconHit.js`): one row per beacon and foreign host:
  `userId`, `beaconId`, `domainId`, `host`, `sightingId`, `createdSighting`,
  `firstSeenAt`, `lastSeenAt`, `hits`, `browserHits` (requests carrying
  `Sec-Fetch-Dest`), `lastAlertAt`, `lastReferrer` (origin only). Unique on
  `{ beaconId, host }`.

Account deletion removes both (added to `ownedModels()`). A beacon whose domain was
deleted is removed lazily: the endpoint treats its token as unknown and deletes the
beacon and its hit rows (so `routes/domains.js` stays untouched).

## Endpoint

`GET /s/<token>.gif` (1×1 transparent GIF) and `GET /s/<token>.css` (an empty comment).
A neutral path, because some kit cleaners drop URLs containing "beacon" or "track".

1. Token check: the file name must match `^[A-Za-z0-9_-]{32}\.(gif|css)$`, else 404
   with no database read. A well-formed unknown token gets the same 200 asset as a real
   one and nothing is recorded, so the response does not tell a prober which tokens
   exist. Token lookups are cached in memory for 30 s (positive and negative, capped).
2. Source host: `Origin` when present and not `null`, else `Referer`. Parsed with
   `URL`, hostname lowercased, trailing dot removed (IDN arrives as punycode). Port is
   ignored. Anything that does not parse as a hostname is `invalid`.
3. Classification (pure, `services/beacon/classify.js`):
   - `allowed`: exact match or `*.suffix` match (subdomains only) on the allowed list;
   - `local`: `localhost`, `*.localhost`, `*.local`, `*.test`, private, loopback and
     link-local IP literals (a developer copy; nothing to take down);
   - `benign`: translation and archive hosts that legitimately frame or copy pages
     (`*.translate.goog`, `webcache.googleusercontent.com`, `web.archive.org`,
     `archive.ph`, `archive.today`, `archive.is`);
   - `none`: no usable source header (stripped or never sent);
   - `foreign`: everything else, including public IP literals.
4. Recording: allowed, local, benign and none only increment counters (allowed hits are
   batched in memory and written at most every 10 s per beacon, so busy login pages do
   not cost one write per view; the count is approximate). Foreign hits upsert the
   `beaconhits` row and the sighting.
5. Response headers: `Cache-Control: no-store, max-age=0`, `Pragma: no-cache`,
   `Expires: 0`, no `ETag`, `Cross-Origin-Resource-Policy: cross-origin` (helmet's
   default `same-origin` would make browsers drop the asset), `Referrer-Policy:
no-referrer`. The body is identical for every outcome, including rate-limited ones,
   so the customer's page never breaks and a prober learns nothing.

## Sighting and alert rules

- First foreign hit for a host: upsert the sighting `{ domainId, lookalike: host }`.
  New: `state: open`, `severity: critical`, similarity from `scoreDomains`. Existing
  (the watch cycle already knew the name): severity raised to critical.
- Event `clone_beacon`, severity critical, `payload { lookalike, referrer (origin
only), hits, beaconId, browser }`, `alertedAt` unset so the delivery job on
  `account-connectors` sends it (high and critical go out within about a minute). On
  `features-base` there is no delivery job yet; the event shows on the dashboard feed
  and the domain page.
- Dedup: one event per host on first sight, then at most one repeat event per host per
  24 h while hits continue (`payload.repeat: true`, hits since the last alert).
- Triage: an `ignored` sighting never raises an event; a `dismissed` one stays quiet when
  it was dismissed at critical, and reopens otherwise (same rule as `diff.js`). The page
  offers "Allow this host", which adds the host to the allowed list and dismisses the
  sighting at critical when the beacon created it.

## Abuse of the endpoint

The token is public, so anyone can forge a `Referer`. Limits (in memory, one process,
same model as `middleware/rate-limit.js`, but expired entries are swept so a spray of
addresses cannot grow the map without bound):

- per client IP: 60 recorded hits per minute; more are served and not recorded;
- per client IP: 3 distinct new foreign hosts per hour (a real visitor opens one clone;
  a forger tries many);
- per beacon: 20 new foreign hosts per UTC day. Past the cap, existing hosts still count,
  no new sightings open, and one `clone_beacon_flood` event (high) is raised that day;
- per beacon: 600 recorded foreign hits per minute.
- `browserHits` counts requests that carry `Sec-Fetch-Dest` (sent by current browsers,
  absent from plain curl). It is shown as evidence, not used as a gate: older browsers
  lack the header and a forger can add it.

## Snippets

Generated per beacon from `BASE_URL`:

1. Image (recommended): `<img src="…/s/T.gif" alt="" width="1" height="1"
referrerpolicy="origin" aria-hidden="true">`.
2. Stylesheet link: `<link rel="stylesheet" href="…/s/T.css" referrerpolicy="origin">`.
3. Line for an existing stylesheet: `@import url("…/s/T.css");` (first line of the file).

`referrerpolicy="origin"` overrides a page-level `no-referrer` policy (meta tag or
header) that a clone adds, as long as the clone keeps the attribute, and it sends only
the origin, never the path or query of the login page (which can carry OAuth state).

## What the beacon cannot catch (shown on the page)

- A clone that removes the snippet, rewrites its URL, or downloads the asset and serves
  it from its own host. Nothing reaches us.
- A clone that strips the `referrerpolicy` attribute and sends `no-referrer`, or a
  browser or extension that strips referrers: the load arrives without a source and is
  only counted as "no referrer".
- The `@import` line inherits the stylesheet's referrer: if the clone links the
  customer's real stylesheet from the customer's own host, the referrer is the customer's
  host and the load looks allowed. Use the image or link snippet in the HTML for that.
- Clones that are never opened (a kit staged but not yet sent) report nothing.
- Caching: the endpoint sends `no-store`, but a clone that saved the asset once serves
  its copy; a clone behind a caching proxy may hide repeat loads. The first load still
  reaches us unless the kit pre-fetched it.
- Forged referrers: a forger can make up hosts; the limits above bound the noise, and
  `browserHits` helps judge it.
- The Microsoft 365 / Entra sign-in page (custom CSS is being retired; see above).

## Settings page

`/settings/beacon` (new tab in the settings sub-nav): per own domain, either "Create
beacon" or the three snippets (read-only text areas), the allowed-host list (one per
line, `*.` prefix for subdomains, validated and converted to punycode), Rotate token,
the counters, and a table of foreign hosts (host, first and last seen, hits, browser
hits, link to the domain page, Allow this host). Each POST is rate-limited per user
(30 per hour) and goes through `originCheck` like every other form.

## Calls made here

- Per-domain beacons rather than one per account: a sighting needs a `domainId`, and
  the allowed list follows from the domain (`domain` and `*.domain` by default).
- The alert is the event; no direct email on this base, to avoid a double send once the
  delivery job merges.
- One `EVENT_LABELS` entry per new kind in `lib/view-helpers.js` so the feed reads well.
- Rotating the token stops the old one at once (the customer redeploys the snippet).
- pino-http still logs each beacon request; tuning access logs is left to the owner.

## Shared files touched

`app/src/app.js` (one mount), `app/src/models/index.js` (two models),
`app/src/services/account.js` (`ownedModels`, plus an `_ownedModels` export for the test), `app/src/lib/view-helpers.js` (two
labels), `app/src/views/settings/_nav.ejs` (one tab), `app/package.json`,
`backend/package.json` and `package-lock.json` (mongoose 8.24.11, as on f01).
