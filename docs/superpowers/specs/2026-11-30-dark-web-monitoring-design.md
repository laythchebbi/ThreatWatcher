# Threat Watcher: dark web monitoring (design)

Date: 2026-11-30. Branch `darkweb-monitoring`, based on `features-all` (2796ad7).
Builds the "sources" half of Plan 3 in
`2026-11-01-ops-center-account-sources-design.md` (section 6.4), adds a ransomware
leak-site feed and an onion reader behind a Tor container, and fixes two places where
the current Dark web page breaks that spec. WHOIS (its section 6.5) is not part of this
round.

## 1. Intent

A customer should see it in Threat Watcher when criminals name them, with no analyst
watching:

1. **Named on a ransomware leak site.** A group posts the customer as a victim.
2. **Staff credentials in a dump.** A combo list or stealer-log release names the
   customer's domain.
3. **Access for sale.** Someone offers a way into the customer's network.

The owner confirmed all three on 2026-11-30 ("exactly this").

### What works today (checked on `features-all`, 2026-11-30)

- The matching works. `services/watch/leaks.js` matches the domain name and brand terms
  (whole word, case-insensitive), cuts an excerpt, rates severity, re-raises a dismissed
  mention when its excerpt changes, and writes `leak_mention` events. The watch cycle
  runs it for every own domain (suppliers are skipped).
- Have I Been Pwned works when a customer adds their own key on the domain page.
- The people watch (`services/people/watch.js`) also reads crawled pages.
- Nothing feeds the crawled-page store in production. `app/data/darkweb-sources.json` is
  `[]`. `scripts/darkweb_crawl.py` is a separate Python job that nothing schedules, reads
  one page per source and needs packages the image lacks. The Docker image has no Tor.
  `deploy/systemd/threat-watcher-crawl.service` (and its timer) point at the legacy `backend/` path.
  (Read from the image and Compose files; the VPS itself was not inspected.)
- The Dark web page shows every mention's `sourceRef` (`darkweb:http://….onion/…`) and
  each search result's page URL, so onion addresses reach customers. Its search box
  searches every crawled page for every customer. Both break the 2026-11-01 decisions.
  The same `sourceRef` also reaches the compliance export, the PDF report and the domain
  page.

## 2. Decisions the owner made

- **Catch all three threats above** (2026-11-30).
- **Approach B: public sources plus a Tor container** (2026-11-30), over A (no Tor) and
  C (a paid feed).
- **Public pages only, never sign in, never interact** (task brief, 2026-11-30).
- **In-app only this round** (2026-11-30): no email or other delivery of leak events
  outside the app. Nothing on `features-all` delivers customer events today.
- From the 2026-11-01 spec, still in force: the operator (admin), not the customer,
  curates sources; Telegram means public channels only; new items become mentions right
  after the source read; customers only search what already matches their own domains;
  Telegram and web mentions link to the exact post or page; onion mentions never show
  the onion address.

## 3. Goals

1. A ransomware victim post naming a watched domain or brand term becomes a mention and a
   `leak_mention` event, visible on the Dark web page and the dashboard, within about
   30 minutes of RansomLook publishing it.
2. The operator adds a public Telegram channel, a web page or an onion page on an admin
   page. Within the next read, matching items appear as mentions for the right customers.
3. Onion pages are read through a Tor container in the Compose stack, with no Tor on the
   host and no new npm dependency.
4. No onion address reaches a customer page, export, report, Sentinel payload or API answer.
5. The admin sees each source's health: last read, items on that read, items kept, last
   error and when.

## 4. Non-goals

- Signing in anywhere: closed forums, private Telegram channels (`t.me/+…`,
  `t.me/joinchat/…`), marketplaces. So access-for-sale coverage is limited to what is
  reposted publicly. The design says so on the admin page, not in marketing copy.
- Downloading leaked files, archives or attachments, or following file-host links.
- A paid feed (approach C). The source kinds are built so one can be added later.
- Sending leak events out of the app (email, Slack, Teams, webhooks, ticketing). The
  owner chose in-app only for this round. Reports and the existing opt-in Sentinel push
  carry them as they do today.
- WHOIS and the rest of Plan 3.
- Back-filling history. Each source reads what it shows now.
- Shipping a list of sources. The repository is public; the operator adds sources on the
  admin page. Only RansomLook is built in.

## 5. Anti-goals

- The app interacts with a criminal site: posts, signs in, solves a captcha, submits a
  form, downloads a file.
- An onion address appears anywhere a customer can see it, including the compliance
  export, the PDF report, the MCP tools and event payloads sent to Sentinel or ticketing.
- A customer sees the source list, another customer's mentions, or the admin pages.
- The Tor container becomes a public proxy, or a relay or exit node.
- The web reader becomes an SSRF path to internal addresses.
- One new item fires two alerts for the same domain (cycle path and read path).

## 6. Approaches considered

- **A. Public sources, no Tor.** RansomLook feed, Telegram reader, web reader. Cheapest;
  misses leak sites RansomLook does not track.
- **B. A plus a Tor container (chosen).** Also reads operator-added onion pages. Costs a
  Tor client on the VPS and an onion list the operator keeps up to date.
- **C. A paid feed** (Flare, KELA, SOCRadar). The only real coverage of closed forums and
  stealer logs; needs money and a contract. Deferred.

ransomware.live was looked at and rejected: its terms forbid commercial use without
written approval. RansomLook's API answers are CC BY 4.0 (commercial use allowed with
credit), need no key, and `GET /api/recent/<n>` returns `group_name`, `post_title`,
`description`, `discovered` and the group's onion `link`.

## 7. The design

### 7.1 Source kinds

Each source is a row in the existing `darkweb_sources` collection (names kept: the
people watch and the cycle already read them, and renaming buys nothing).

| Kind         | Added by                          | Read                                                            | Interval |
| ------------ | --------------------------------- | --------------------------------------------------------------- | -------- |
| `ransomlook` | built in, one row created at boot | `https://www.ransomlook.io/api/recent/100`                      | 30 min   |
| `telegram`   | admin                             | `https://t.me/s/<channel>` (public web preview)                 | 30 min   |
| `web`        | admin                             | the https page, plus same-host links on it (cap 20)             | 60 min   |
| `onion`      | admin                             | the onion page through Tor, plus same-host links on it (cap 10) | 60 min   |

Kind is detected from the link the admin pastes: `t.me/<name>` or `t.me/s/<name>` is
telegram; a host ending `.onion` is onion; any other `https://` link is web; `http://`
clearnet links, IPs, `t.me/+…` and `t.me/joinchat/…` are refused with a message.
`RANSOMLOOK_ENABLED` (default true) turns the built-in row off.

New fields on a source: `nextReadAt`, `readingSince` (claim), `lastItems`, `itemsKept`
(computed on the admin page), `lastError`, `lastErrorAt`, `failures` (for back-off),
`addedBy`. The existing `lastCrawledAt` and `lastStatus` stay and are written by the new
readers.

### 7.2 Items

Each item read is a row in the existing `darkweb_pages` collection (90-day expiry stays),
keyed `{ sourceUrl, pageUrl }` as today, with new fields:

- `sourceKind`: one of the kinds above.
- `ref`: the reference that customers may see and that mentions are keyed on.
  telegram: `https://t.me/<channel>/<postId>`; web: the page URL;
  ransomlook: `ransomlook:<group>:<sha256(title) first 16 hex>`;
  onion: `onion:<sha256(pageUrl) first 16 hex>`. One function, `itemRef(page)`, builds it
  and falls back to the onion form for legacy rows without `ref`.
- `link`: what a customer may open. Telegram post URL, web page URL, or for ransomlook
  `https://www.ransomlook.io/group/<group>`. Never set for onion items, and never an
  `.onion` host for any kind (asserted in code, not only by convention).
- `group` (ransomlook only), `publishedAt` (post date where the source gives one).

`pageUrl` keeps the real address, onion included. It is read only by the readers and the
admin pages.

For ransomlook, the stored text is `post_title` plus `description`. The group's onion
`link` from the API is not stored.

### 7.3 Readers

All readers return `{ items, error }` and take an injectable fetch, so the suite makes no
network calls.

- **RansomLook**: JSON through `fetchGuarded` (SSRF guard, size cap). New posts only:
  an item whose `ref` already exists with the same text hash is skipped.
- **Telegram**: HTML of `t.me/s/<channel>` through `fetchGuarded`, parsed with cheerio:
  each `.tgme_widget_message` gives post id, date and text. A page with no posts or
  a redirect (Telegram answers 302 for a channel that does not exist or is
  not public) sets the source error. HTTP 429 doubles the next
  interval (see 7.4).
- **Web**: page through `fetchGuarded` (https only, SSRF guard, redirects not followed),
  text via cheerio. Then up to 20 links on that page to the same host, also through
  `fetchGuarded`. `robots.txt` is fetched once per host per day; a disallowed path is
  skipped. Links ending in an archive, document or binary extension are never fetched.
- **Onion**: same as web, through an undici `Socks5ProxyAgent` pointed at `TOR_SOCKS_URL`
  (undici 8.12 ships it; host names go to Tor as domain names, so `.onion` resolves inside
  Tor). Only hosts ending `.onion` go through Tor; the onion reader refuses anything else,
  and the clearnet readers refuse `.onion`. Same-host links capped at 10, text only, the
  same extension block, a 2 MB body cap and a 60 s timeout. No robots check (onion sites
  rarely serve one; the cap and interval keep load low). When `TOR_SOCKS_URL` is unset,
  onion sources are marked "Tor not configured" and skipped.

Every request carries `User-Agent: ThreatWatcher/2 (brand monitoring)`, and each kind has
its own token bucket in `providers.js`: ransomlook 2/min, telegram 10/min, web 20/min,
onion 10/min.

`fetchGuarded` today caps bodies at 256 KB and fixes its User-Agent; it gains options
for both (2 MB for onion and web pages).

No reader submits a form, sends a cookie it was given back to the site, or follows a
redirect.

### 7.4 The source job

A second in-process scheduler next to the watch scheduler, like the others in
`server.js`. Every 2 minutes it atomically claims due sources (`enabled`,
`nextReadAt <= now`, claim older than 20 minutes is abandoned) with concurrency 2, runs
the reader, stores items, then matches (7.5). Next read = now + interval + up to 10%
jitter. On error the interval doubles per consecutive failure, capped at 6 hours; a good
read resets it.

### 7.5 Matching right after a read

New or changed items (by text hash) from that read are matched against every own domain
(suppliers skipped, as in the cycle) with the existing `termRegex`, `matchPage`,
`mentionSeverity` and `diffMentions`. The code that today lives inside `runLeaks` for
upserting mentions and writing events is pulled out into one function used by both
paths. Domains still in their baseline (`baselineDoneAt` null) get mentions whose events
carry `baseline: true`, as their first cycle would.

The cycle's darkweb leak step stays (it covers a newly added domain's first match against
items already stored) and now keys mentions on `itemRef(page)` too. Both paths can see the same
new item at the same moment (and two web sources can link the same page), so the read,
compare, write sequence in `runLeaks` is not enough. The shared function decides "new or
changed" with one atomic conditional write per mention: an upsert filtered on
`{ domainId, sourceRef, excerptHash: { $ne: newHash } }` that reports whether it inserted
or modified a row; a duplicate-key error on the unique index means another writer got
there first and counts as "no change". An event is written only when this write changed
something. A test runs both paths concurrently on one item and expects one event.

Severity for ransomlook items (builder-check call): **critical** when the post holds the
domain itself (RansomLook descriptions usually start with the victim's website) or a
customer term; **high** when only the label taken from the domain matches (short or
common labels give false hits, which is why the existing ladder keeps label-only hits
lower). Other kinds keep the existing ladder. The same rule applies in both paths.

`mentions.source` gains `ransomware`, `telegram`, `web` and `onion`. Old `darkweb` rows
stay valid. Mentions gain an optional `link` copied from the item.

### 7.6 Where mentions show up (no onion address anywhere)

`sourceRef` is already opaque for onion items after 7.2, so every place that prints it
(compliance export, PDF report, event payloads, the action-log label written when a
mention is dismissed in `routes/domains.js`) stops showing onion addresses without
touching `routes/domains.js` or `views/domain.ejs`.

**Excerpts are redacted too** (builder-check call, following the owner's "never show the
onion address"). Third-party text (onion pages, Telegram posts, RansomLook descriptions)
often quotes `.onion` links, and the excerpt is shown raw on the domain page and sent in
event payloads to Sentinel. Every `<56 base32 chars>.onion` (and v2 16-char) host in an
excerpt is replaced by `[onion address]` before the excerpt is hashed, so a mention does
not re-raise because of redaction. The stored item text stays raw for the admin search.

A one-time, idempotent migration at boot rewrites: mention `sourceRef` values of the
form `darkweb:<url with .onion host>` to `onion:<hash>`; onion hosts inside mention
excerpts (and their `excerptHash`); event payload `sourceRef` and `excerpt`; people-watch
match `ref` and excerpt (`views/settings/people.ejs` prints `ref`); and action-log labels.
The people watch switches to `itemRef` and the redaction for new matches.

The domain page (`views/domain.ejs`, off limits this round) prints `m.source` raw, so the
new kinds show there as `ransomware`, `telegram`, `web`, `onion` until that file can be
touched. Accepted for this round; listed as a follow-up.

Places that name the source by kind get labels for the new kinds: the Dark web page,
`event-subject.ejs`, the PDF report and CSV (`srcDarkweb`/`srcHibp` grow to one label
per kind, English and French), compliance rows, and `mcp/shape.js` (which today folds
everything that is not HIBP into "darkweb"). Labels: "Ransomware leak site",
"Telegram", "Web", "Onion", "Have I Been Pwned"; French as the dossier and compliance
i18n already do.

A test renders each of those outputs with an onion item and asserts no `.onion` string
appears.

### 7.7 Customer page

`/dark-web` keeps its URL and nav label.

- Open mentions across the customer's own domains, newest first, filter by source.
- Each row: severity, domain, source label, date, matched terms, excerpt, and an "Open"
  link when the mention has a `link`. Onion rows say "Onion source" and nothing more.
- Coverage line: "Watching N sources: ransomware leak sites, Telegram channels, web
  pages and onion pages", counts only; no list.
- Search: over the customer's own mentions' excerpts and matched terms only.
- Credit line under the list when any ransomware mention is shown: "Ransomware leak-site
  data from RansomLook (CC BY 4.0)" with a link to ransomlook.io.

### 7.8 Admin

`ADMIN_EMAILS` in config (comma-separated, lower-cased, like `SIGNUP_ALLOWED`). A signed
in, verified user whose email is listed is an admin. `/admin/*` answers 404 to everyone
else. The sidebar shows **Admin** only to admins.

- `/admin/sources`: add a link (kind detected, title optional), list with kind, enabled,
  last read, items on last read, items kept, last error and when; enable, disable,
  delete (delete also removes that source's items). The built-in RansomLook row can be
  disabled but not deleted. A short note states the rules: public pages only, no sign-in,
  no files; what each kind cannot see.
- `/admin/search`: the full-text search over every stored item that the customer page
  loses, showing title, source kind, date, excerpt and `pageUrl` (onion included: this is
  the operator).
- All admin POSTs go through the existing origin check (`middleware/origin-check.js`).

### 7.9 Tor container

- `deploy/tor/Dockerfile`: `debian:bookworm-slim` plus Debian's `tor` package. No
  third-party image.
- `deploy/tor/torrc`: `SocksPort 0.0.0.0:9050`, `SocksPolicy accept 172.16.0.0/12`,
  `SocksPolicy accept 10.0.0.0/8`, `SocksPolicy reject *`, `ORPort 0`, `ExitRelay 0`,
  `ClientOnly 1`, `Log notice stdout`.
- Compose: service `tor` on the `internal` network only, no published port, restart
  unless-stopped, a healthcheck that the SOCKS port answers. The app gets
  `TOR_SOCKS_URL: socks5://tor:9050`.
- The Python crawler, its systemd service and timer units, `seed-sources.js`, the `seed:sources` script and
  `data/darkweb-sources.json` are removed; the admin page replaces them. `deploy/README.md`
  gets a short section: what the tor service is, how to check it, and that onion sources
  are added on `/admin/sources`.

### 7.10 Constraints

- Everything in the v2 constraints: Node 22, one process, MongoDB only, CommonJS with
  checkJs, `node --test`, prettier not on `.ejs`, the four gates.
- No new npm dependency (undici and cheerio are already there).
- Tests stay hermetic: no RansomLook, Telegram, web or Tor calls in the suite.
- Do not edit `app/src/routes/domains.js` or `app/src/views/domain.ejs` (another session
  owns them right now).
- The guard tests (`contrast`, `agency-words`) stay green.

## 8. Left to the builder

- Exact cheerio selectors (fixtures from a saved public preview page).
- The extension blocklist and link-following details within the caps above.
- Admin page layout within the existing look.

## 9. What "verified" will mean

- Unit and route tests for each reader against fixtures, the job, matching, the no-onion
  rule on every output, admin access (404 for non-admins), and the migration.
- A local boot with a fake Tor-less config showing ransomlook items matched against a
  seeded domain from a fixture.
- The Tor container built and a `.onion` fetch through it, if Docker is available on the
  Mac; otherwise stated as not verified.
- Nothing is verified on the VPS until the owner deploys.
