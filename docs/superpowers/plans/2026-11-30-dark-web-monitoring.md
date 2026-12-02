# Dark web monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Feed the leak matcher from a built-in RansomLook ransomware feed and from
operator-added Telegram, web and onion sources (onion through a Tor container), match
right after each read, and keep onion addresses away from every customer-facing output.

**Architecture:** A new `app/src/services/darkweb/` folder holds pure helpers (refs,
redaction, kind detection), four readers with injectable fetch, and an in-process source
job like the other schedulers in `server.js`. Mention writing moves out of `runLeaks` into
one atomic writer that both the watch cycle and the source job call. Admin pages live
under `/admin`, gated by `ADMIN_EMAILS`, answering 404 to everyone else.

**Tech Stack:** Node 22, Express 4, EJS, mongoose 8, undici 8 (`fetch`, `Socks5ProxyAgent`),
cheerio, zod 4, `node --test` with mongodb-memory-server.

**Spec:** `docs/superpowers/specs/2026-11-30-dark-web-monitoring-design.md`

## Global Constraints

- Node >= 22.19, CommonJS `.js` with JSDoc under `checkJs`; `node --test`; prettier
  never touches `.ejs`.
- No new npm dependency. undici 8.12.3 and cheerio 1.0.0 are already in `app/package.json`.
- Hermetic tests: no RansomLook, Telegram, web or Tor request in the suite. Every reader
  takes `fetchImpl`.
- Do not edit `app/src/routes/domains.js` or `app/src/views/domain.ejs`.
- User-Agent on every reader request: `ThreatWatcher/2 (brand monitoring)`.
- Intervals: ransomlook 30 min, telegram 30 min, web 60 min, onion 60 min, plus up to 10%
  jitter; failures double the interval, capped at 6 h. Job tick every 2 min, concurrency 2,
  claim expiry 20 min.
- Buckets (per minute): ransomlook 2, telegram 10, web 20, onion 10.
- Link caps: web 20 same-host links, onion 10. Body cap 2 MB for web and onion pages.
  Onion timeout 60 s.
- RansomLook endpoint: `https://www.ransomlook.io/api/recent/100`. Customer link:
  `https://www.ransomlook.io/group/<group>`. Credit line:
  "Ransomware leak-site data from RansomLook (CC BY 4.0)".
- Refs: telegram `https://t.me/<channel>/<postId>`; web the page URL; ransomlook
  `ransomlook:<group>:<first 16 hex of sha256(title)>`; onion and legacy
  `onion:<first 16 hex of sha256(pageUrl)>`.
- Redaction token: `[onion address]`.
- Mention sources: existing `darkweb`, `hibp`, plus `ransomware`, `telegram`, `web`,
  `onion`. Labels en: "Ransomware leak site", "Telegram", "Web", "Onion", "Dark web"
  (legacy), "Have I Been Pwned". fr: "Site de fuite rançongiciel", "Telegram", "Web",
  "Onion", "Web clandestin", "Have I Been Pwned".
- Refused admin links, with this copy: `t.me/+…` and `t.me/joinchat/…` give "Private
  channels need a signed-in Telegram account, which this version does not use."; any
  `http://` clearnet link, IP host or non-URL gives "Use an https:// link, a public
  t.me channel or an .onion address."
- Four gates before any "done": `npm run lint`, `npm run typecheck`, `npm test`,
  `npm audit --audit-level=high` (from the repo root). Gate chains abort on failure
  (`cmd >/dev/null || { echo FAIL; exit 1; }`).
- Commits stage explicit paths only, never `git add -A`.

## Review Focus

1. A source answers with something unexpected: RansomLook returns an HTML error page or
   a non-array; Telegram returns a page of media-only posts. Expect a source error or an
   empty read, never a crash or an empty-text item. (Task 6 tests.)
2. The admin pastes a messy link: spaces, upper case, `t.me/name/123` (a post), or
   `https://t.me/s/name?before=10`. Expect the channel `name`, normalised. (Task 3 test.)
3. A Telegram post or RansomLook description quotes an onion link. Expect it redacted in
   the mention excerpt and the event payload, raw in `/admin/search`. (Tasks 2, 5, 12.)
4. A source is deleted while it is being read. Expect no crash and no items left behind
   for it. (Task 8 test.)
5. A domain is added after items are already stored. Expect its first cycle to match
   them as baseline, once. (Task 5 test.)

---

### Task 1: Config and admin access

**Files:**

- Modify: `app/src/config.js` (schema), `app/.env.example`
- Create: `app/src/middleware/admin.js`
- Modify: `app/src/app.js` (set `res.locals.isAdmin`), `app/src/views/partials/sidebar.ejs`
- Test: `app/tests/admin-access.test.js`

**Interfaces:**

- Produces: `env.ADMIN_EMAILS: string[]` (lower-cased, same transform as
  `SIGNUP_ALLOWED`); `env.TOR_SOCKS_URL: string | undefined`;
  `env.RANSOMLOOK_ENABLED: boolean` (default `true`; use `.default(true)` on the output
  type, see the zod 4 gotcha). `isAdmin(user) -> boolean` (verified and email listed) and
  `requireAdmin(req, res, next)` (404 via `next()` falling through to the app's 404, or
  `res.status(404).render("error", …)` as the app's 404 does) in `middleware/admin.js`.

- [ ] **Step 1: Write the failing tests** in `admin-access.test.js`: `isAdmin` is false for
      an unverified listed user, false for a verified unlisted user, true for a verified
      listed user with different case in the email. Route test: `GET /admin/sources`
      gives 404 for a signed-in non-admin and 302 to `/login` for a signed-out visitor
      (Task 12 makes it 200 for an admin). Sidebar: an admin's `/dark-web` HTML contains `href="/admin/sources"`,
      a non-admin's does not. Set `process.env.ADMIN_EMAILS = "boss@example.com"` before
      requiring helpers.
- [ ] **Step 2: Run** `node --test app/tests/admin-access.test.js` and see it fail.
- [ ] **Step 3: Implement** the config fields, `middleware/admin.js`, `res.locals.isAdmin`
      next to `res.locals.user` in `app.js`, an `/admin` router stub in `app.js` that uses
      `requireAuth` then `requireAdmin` (routes come in Task 11), and an "Admin" section with
      "Sources" (`/admin/sources`) and "Search" (`/admin/search`) at the end of the sidebar,
      rendered only when `isAdmin`. Add the three variables to `.env.example` with comments.
- [ ] **Step 4: Run** the test file; expect PASS. Run `npm run typecheck`.
- [ ] **Step 5: Commit** `feat(app): admin flag from ADMIN_EMAILS`.

### Task 2: Refs, links and onion redaction

**Files:**

- Create: `app/src/services/darkweb/refs.js`
- Test: `app/tests/darkweb-refs.test.js`

**Interfaces:**

- Produces:

  - `isOnionHost(host: string) -> boolean` (ends `.onion`, case-insensitive).
  - `redactOnion(text: string) -> string`: replaces every `[a-z2-7]{56}.onion` and
    `[a-z2-7]{16}.onion` host (case-insensitive, with optional scheme and path kept out)
    with `[onion address]`. Also replaces any other `*.onion` host token.
  - `itemRef(page) -> string` and `itemLink(page) -> string | null` per the refs and links
    in Global Constraints; legacy pages (no `sourceKind`) get the onion form; `itemLink`
    returns null for onion and legacy, and returns null whenever the computed URL's host
    is an onion host.
  - `mentionSourceFor(page) -> "ransomware"|"telegram"|"web"|"onion"|"darkweb"`
    (`darkweb` for legacy pages without `sourceKind`).

- [ ] **Step 1: Write the failing tests**: `redactOnion("see http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion/x now")`
      equals `"see http://[onion address]/x now"`; a v2 16-char host is redacted; text with
      no onion is unchanged; `itemRef` for each kind matches the Global Constraints formats
      (assert the 16-hex shape with `/^onion:[0-9a-f]{16}$/`); `itemRef` of a legacy page
      `{ pageUrl: "http://x.onion/a" }` starts with `onion:` and contains no `.onion`;
      `itemLink` returns `https://t.me/acmeleaks/42` for a telegram page and null for onion,
      legacy, and a web page whose `pageUrl` host ends `.onion`.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** with `node:crypto` sha256.
- [ ] **Step 4: Run**; expect PASS.
- [ ] **Step 5: Commit** `feat(app): item refs and onion redaction`.

### Task 3: Models and kind detection

**Files:**

- Modify: `app/src/models/darkwebSource.js`, `app/src/models/darkwebPage.js`,
  `app/src/models/mention.js`
- Create: `app/src/services/darkweb/kinds.js`
- Test: `app/tests/darkweb-kinds.test.js`

**Interfaces:**

- Produces:

  - `DarkwebSource`: `kind` enum `["ransomlook","telegram","web","onion","forum","other"]`
    (last two legacy), `channel` (telegram name), `builtin: Boolean`, `nextReadAt: Date`
    (default now, indexed), `readingSince: Date|null`, `lastItems: Number`,
    `lastError: String|null`, `lastErrorAt: Date|null`, `failures: Number` (default 0),
    `addedBy: ObjectId`. Existing fields stay.
  - `DarkwebPage`: `sourceKind` (same enum minus legacy), `ref: String` (indexed),
    `link: String|null`, `group: String`, `publishedAt: Date`, `textHash: String`.
  - `Mention`: `source` enum adds `ransomware`, `telegram`, `web`, `onion`; new optional
    `link: String`.
  - `detectKind(input: string) -> { kind, url, channel? } | { error: string }` in
    `kinds.js`, with the two refusal messages from Global Constraints verbatim.
    Normalised URLs: telegram `https://t.me/s/<channel>`; web and onion the parsed URL's
    `href` without the hash.

- [ ] **Step 1: Write the failing tests**: `detectKind("  https://T.me/AcmeLeaks/123 ")`
      gives `{ kind: "telegram", channel: "acmeleaks", url: "https://t.me/s/acmeleaks" }`;
      `t.me/s/acmeleaks?before=10` gives the same; `https://t.me/+abc` and
      `https://t.me/joinchat/abc` give the private-channel message;
      `http://forum.example.com/` and `https://10.0.0.1/` and `not a url` give the https
      message; `http://abc…(56).onion/leaks` gives `kind: "onion"` (http allowed for onion);
      `https://forum.example.com/t/1#x` gives `kind: "web"` and no hash. Model test with
      `withDb`: a Mention with `source: "ransomware"` and `link` saves.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** the model fields and `kinds.js`. Telegram channel names are
      `[a-z0-9_]{4,64}` after lower-casing; anything else is the https message.
- [ ] **Step 4: Run**; expect PASS.
- [ ] **Step 5: Commit** `feat(app): source kinds and item fields`.

### Task 4: Atomic mention writer

**Files:**

- Create: `app/src/services/watch/mention-writer.js`
- Modify: `app/src/services/watch/leaks.js` (`runLeaks` uses the writer)
- Test: `app/tests/mention-writer.test.js`; existing `tests/leaks.test.js` must stay green

**Interfaces:**

- Consumes: `hashExcerpt`, `compare` from `severity.js`.
- Produces: `writeMentions(domain, candidates, { models, now, baseline }) -> Promise<{ mentions: number, events: number }>`.
  A candidate is `{ source, sourceRef, excerpt, matchedTerms, severity, link? }`.
  For each candidate: one `Mention.updateOne` with filter
  `{ domainId, sourceRef, excerptHash: { $ne: hash } }`, `upsert: true`, `$set` of the
  changed fields (state `open`, `lastSeenAt`, excerpt, hash, terms, `link`, and
  severity = the higher of the candidate's and the stored one, read beforehand; only
  the write decides "changed"), `$setOnInsert` of `userId`, `domainId`, `source`, `firstSeenAt`.
  Result `upsertedCount + modifiedCount > 0` means changed. Error code 11000 means
  another writer won: not changed. Write the `leak_mention` event only when changed,
  payload as `diffMentions` builds it today, plus `baseline: true` when `baseline`.
  `diffMentions` stays exported (tests use it).

- [ ] **Step 1: Write the failing tests**: a new candidate gives one mention and one
      event; the same candidate again gives zero events; a changed excerpt re-opens a
      dismissed mention and gives one event; `baseline: true` puts `baseline: true` in the
      payload; **concurrency**: `Promise.all` of two `writeMentions` calls with the same
      candidate for the same domain gives exactly one mention and one event.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** the writer and make `runLeaks` call it with the candidates
      from its sources.
- [ ] **Step 4: Run** `node --test app/tests/mention-writer.test.js app/tests/leaks.test.js app/tests/cycle-signals.test.js`; expect PASS.
- [ ] **Step 5: Commit** `refactor(app): one atomic mention writer`.

### Task 5: Item matching shared by both paths

**Files:**

- Modify: `app/src/services/watch/leaks.js`
- Test: `app/tests/leaks.test.js` (add cases), `app/tests/darkweb-match.test.js`

**Interfaces:**

- Consumes: `itemRef`, `itemLink`, `redactOnion`, `mentionSourceFor` (Task 2);
  `writeMentions` (Task 4).
- Produces:

  - `candidatesForItems(domain, items) -> object[]` in `leaks.js`: runs `matchPage`,
    redacts the excerpt before anything else uses it, sets `sourceRef: itemRef(item)`,
    `source: mentionSourceFor(item)`, `link: itemLink(item)`, severity from
    `mentionSeverity`, except ransomlook items: `critical` when the excerpt holds the
    domain (the existing domain regex) or a matched customer term, else `high`.
  - `matchItemsForAllDomains(items, { models, now }) -> Promise<{ mentions, events }>`:
    loads every Domain with `kind !== "supplier"`, builds terms the way `runLeaks` does,
    calls `writeMentions` with `baseline: !domain.baselineDoneAt`.
  - `darkwebPagesSource.find` uses `candidatesForItems`.

- [ ] **Step 1: Write the failing tests**: a ransomlook item whose description contains
      `acme-corp.com` is critical; one matching only the label `acme-corp` is high; one
      matching customer term `acme bank` is critical; a telegram item's mention has
      `link === "https://t.me/acmeleaks/42"` and `source === "telegram"`; an onion item's
      mention excerpt contains `[onion address]` and no `.onion`, and its event payload
      excerpt has no `.onion`; `matchItemsForAllDomains` skips a supplier domain and marks a
      domain with `baselineDoneAt: null` as baseline; **Review Focus 5**: store an item, then
      create a domain and run `runLeaks` with `since: null`: one baseline mention, and a
      second `runLeaks` gives zero events. The existing cycle test expecting
      `["darkweb", "hibp"]` for a legacy page stays green.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the leaks, match and cycle-signals tests; expect PASS.
- [ ] **Step 5: Commit** `feat(app): match items for every domain, onion-safe excerpts`.

### Task 6: RansomLook and Telegram readers

**Files:**

- Modify: `app/src/services/watch/http.js` (`fetchGuarded` options), `app/src/services/watch/providers.js` (buckets)
- Create: `app/src/services/darkweb/readers/ransomlook.js`, `app/src/services/darkweb/readers/telegram.js`
- Create fixtures: `app/tests/fixtures/darkweb/ransomlook-recent.json`,
  `app/tests/fixtures/darkweb/telegram-channel.html` (hand-written, using the real
  markup: `div.tgme_widget_message[data-post="<channel>/<id>"]`,
  `.tgme_widget_message_text`, `time[datetime]`; one post with text, one media-only post
  with no text element, one post quoting an onion link)
- Test: `app/tests/darkweb-readers.test.js`

**Interfaces:**

- Produces:

  - `fetchGuarded(url, { …existing, bodyCap?: number, userAgent?: string, accept? })`,
    defaults unchanged (256 KB, current UA).
  - Reader shape, shared by every reader:
    `read(source, { fetchImpl, buckets, now }) -> Promise<{ items: Item[], error: string|null, status?: number }>`
    where `Item = { pageUrl, title, body, sourceKind, ref, link, group?, publishedAt? }`
    (`ref`/`link` computed with Task 2's helpers).
  - `ransomlook.read`: GET the endpoint with `accept: "application/json"`; error
    `"bad_response"` when the body is not a JSON array; each post becomes an item with
    `pageUrl = "ransomlook:" + group + ":" + post_title`, `title = post_title`,
    `body = description || ""`, `group`, `publishedAt = discovered`. The post's `link`,
    `magnet` and `screen` are dropped.
  - `telegram.read`: GET `https://t.me/s/<channel>` with `accept: "text/html"`; status
    3xx gives error `"channel_not_found"`; 429 gives error `"rate_limited"` with
    `status: 429`; zero posts gives `"no_posts"`; media-only posts are skipped.
  - `buckets.ransomlook`, `buckets.telegram`, `buckets.web`, `buckets.onion` per Global
    Constraints.

- [ ] **Step 1: Write the failing tests** against a stub `fetchImpl` that serves the
      fixtures (three posts; each fixture post has a `link` with an onion host, and one
      `description` quotes an onion link): ransomlook returns three items with the exact ref
      shape; no item has a `link` field holding `.onion` and no item field other than that
      one `body` contains `.onion` (the body stays raw; redaction happens at match time);
      HTML body gives
      `bad_response`; telegram returns the text posts with refs `https://t.me/<ch>/<id>` and
      ISO `publishedAt`, skips the media-only post; 302 gives `channel_not_found`; 429 gives
      `rate_limited`; every request seen by the stub carries `User-Agent: ThreatWatcher/2 (brand monitoring)`.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.** `fetchGuarded` keeps its SSRF guard; the readers pass
      `fetchImpl` through so tests stub it (and the `resolver` option with a stub resolver
      returning a public IP).
- [ ] **Step 4: Run**; expect PASS. Run the existing http tests too.
- [ ] **Step 5: Commit** `feat(app): RansomLook and Telegram readers`.

### Task 7: Web and onion readers

**Files:**

- Create: `app/src/services/darkweb/readers/web.js`, `app/src/services/darkweb/readers/onion.js`,
  `app/src/services/darkweb/robots.js`
- Test: `app/tests/darkweb-web-onion.test.js`

**Interfaces:**

- Produces:

  - `pageText(html) -> { title, body, links: string[] }` (cheerio; drops `script`,
    `style`, `noscript`; absolute same-document links only).
  - `followable(base: URL, href: string, cap) -> string[]`: same host, http(s), no hash,
    not ending in `.zip .rar .7z .tar .gz .tgz .exe .msi .dll .apk .iso .img .bin .pdf
.doc .docx .xls .xlsx .csv .txt .sql .json .db`, unique, first `cap`.
  - `robotsAllows(url, { fetchImpl, now, cache }) -> Promise<boolean>`: `User-agent: *`
    `Disallow` prefixes only; fetch once per host per 24 h; a missing or failing
    robots.txt allows.
  - `web.read`: seed page then up to 20 followable links, each through `fetchGuarded`
    with `bodyCap: 2 * 1024 * 1024`, skipping robots-disallowed paths; refuses onion
    hosts (`error: "onion_host"`).
  - `onion.read(source, { fetchImpl, dispatcher, … })`: refuses non-onion hosts
    (`error: "not_onion"`); when `env.TOR_SOCKS_URL` is unset and no `dispatcher` is
    passed, returns `error: "tor_not_configured"`; else builds
    `new Socks5ProxyAgent(env.TOR_SOCKS_URL)` once, fetches with
    `redirect: "manual"`, 60 s timeout, 2 MB cap, the UA, and up to 10 followable links.
    No SSRF resolver step (Tor resolves).

- [ ] **Step 1: Write the failing tests**: `followable` drops other hosts, `.zip`, `.pdf`,
      `mailto:` and hash links, caps at the given number; `robotsAllows` false for a
      disallowed prefix, true when robots.txt 404s, one robots fetch for two pages on the
      same host; `web.read` reads the seed plus linked pages up to the cap and refuses an
      onion URL; `onion.read` with no Tor config gives `tor_not_configured`; with a stub
      `fetchImpl` and dummy `dispatcher` reads seed plus links; refuses
      `https://example.com`; the stub sees `redirect: "manual"`.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run**; expect PASS.
- [ ] **Step 5: Commit** `feat(app): web and onion readers`.

### Task 8: Source job and boot wiring

**Files:**

- Create: `app/src/services/darkweb/job.js`
- Modify: `app/src/server.js`
- Test: `app/tests/darkweb-job.test.js`

**Interfaces:**

- Consumes: readers (Tasks 6, 7), `matchItemsForAllDomains` (Task 5).
- Produces:

  - `READERS: Record<kind, reader>` and `INTERVAL_MS: Record<kind, number>`.
  - `ensureBuiltinSources({ models, enabled }) -> Promise<void>`: upserts the one
    `ransomlook` row (`builtin: true`, url = endpoint), sets `enabled` from
    `env.RANSOMLOOK_ENABLED` only when the row is created (the admin's toggle wins after).
  - `claimSource(now) -> Promise<doc|null>` like `claimDomain`.
  - `readSource(source, deps) -> Promise<{ stored: number, changed: number, error: string|null }>`:
    runs the reader; upserts items on `{ sourceUrl, pageUrl }` with
    `textHash = sha256(title + "\n" + body)`; collects items that are new or whose
    `textHash` changed; skips storage if the source no longer exists (deleted mid-read);
    calls `matchItemsForAllDomains(changedItems, …)`; updates `lastCrawledAt`,
    `lastStatus` (`ok` | `error` | `unreachable`), `lastItems`, `lastError`,
    `lastErrorAt`, `failures`, `nextReadAt` (interval × 2^failures capped at 6 h, plus
    jitter from an injectable `random`), clears `readingSince`.
  - `createSourceScheduler({ deps, intervalMs = 120_000, concurrency = 2, now })` with
    `start`, `stop`, `tick`, same shape as `createScheduler`.
  - `server.js`: after `db.connect()`, `await ensureBuiltinSources(…)`, then
    `runOnionMigration` (Task 9), then start the source scheduler next to the others and
    stop it on shutdown.

- [ ] **Step 1: Write the failing tests** with stub readers injected through `deps.readers`:
      a due source is claimed once even with two concurrent `tick`s; a read stores items and
      creates mentions for a matching domain; a second identical read creates no events; a
      reader error sets `lastError`, `lastStatus: "error"`, `failures: 1` and `nextReadAt`
      about 2 × interval later; a following good read resets `failures` to 0; `rate_limited`
      doubles the same way; **Review Focus 4**: delete the source inside the stub reader:
      `readSource` resolves, and no `DarkwebPage` with that `sourceUrl` exists afterwards;
      `ensureBuiltinSources` twice leaves one row and does not re-enable a row the admin
      disabled.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement**, then wire `server.js`.
- [ ] **Step 4: Run** the job tests and `node --test app/tests/server*.test.js` if any;
      expect PASS.
- [ ] **Step 5: Commit** `feat(app): source job reads and matches on schedule`.

### Task 9: Onion migration, people watch and demo seed

**Files:**

- Create: `app/src/services/darkweb/migrate.js`
- Modify: `app/src/services/people/watch.js`, `app/src/models/personMatch.js` (comment),
  `app/scripts/seed-demo.js`
- Test: `app/tests/darkweb-migrate.test.js`, existing people-watch tests stay green

**Interfaces:**

- Produces: `runOnionMigration({ models }) -> Promise<{ mentions, events, personMatches, actions }>`,
  idempotent. Rewrites `Mention.sourceRef` of the form `darkweb:<url>` with an onion host
  to `onion:<hash of url>` (same hash as `itemRef`); redacts onion hosts in
  `Mention.excerpt` and recomputes `excerptHash`; in `Event` with
  `kind: "leak_mention"`, rewrites `payload.sourceRef` and redacts `payload.excerpt`; in
  `PersonMatch` with `source: "leak"`, rewrites `ref` and redacts `excerpt`; in
  `ActionLog` with `subject: "mention"`, rewrites `label`. If a rewritten mention ref
  collides with an existing one on the unique index, delete the older duplicate.
- People watch: `keep("leak", itemRef(page), …)` and redact the excerpt.
- `seed-demo.js`: give its pages `sourceKind`, `ref`, and use `itemRef` for mention refs.

- [ ] **Step 1: Write the failing tests**: seed one row of each kind with onion values;
      after `runOnionMigration` no field listed above contains `.onion`; the mention ref
      equals `itemRef({ pageUrl })`; a second run changes nothing (all counts 0); a people
      watch run against an onion page stores a ref starting `onion:` and an excerpt with no
      `.onion`.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the migrate tests, `node --test app/tests/people-*.test.js`, and any
      test that `git grep -l seed-demo app/tests` lists; expect PASS.
- [ ] **Step 5: Commit** `feat(app): migrate stored onion references`.

### Task 10: Source labels in every output

**Files:**

- Create: `app/src/lib/leak-sources.js`
- Modify: `app/src/services/reports/data.js`, `reports/pdf.js`, `reports/csv.js`,
  `reports/i18n.js`, `app/src/services/compliance/rows.js`, `app/src/mcp/shape.js`,
  `app/src/views/partials/event-subject.ejs`, `app/src/routes/people.js` (if
  `SOURCE_LABELS` needs nothing, leave it)
- Test: `app/tests/leak-outputs.test.js`; existing report, compliance and MCP tests updated
  only where they assert the two-source shape

**Interfaces:**

- Produces: `LEAK_SOURCES = ["ransomware","telegram","web","onion","darkweb","hibp"]` and
  `leakSourceLabel(source, lang = "en") -> string` with the labels from Global
  Constraints.
- `report.leaks.bySource` gains a key per source (zero when none); the PDF summary line
  and CSV rows list every source with a non-zero count, plus darkweb and hibp always
  (keeps today's output for old accounts). The PDF ref column uses `sourceRef` as is for
  `onion:`/`ransomlook:` refs, hostname for URL refs.
- `mcp/shape.js`: `source` is the stored source when it is in `LEAK_SOURCES`, else
  `"darkweb"`.
- Compliance `collectedFrom` gets the new keys (en and fr) via `leakSourceLabel`.

- [ ] **Step 1: Write the failing test**: build a fixture account with one mention of
      each new source, including an onion mention after migration-style refs and a redacted
      excerpt; render the PDF text (whatever the existing report tests use to read it), the
      CSV, both compliance exports, `mentionSummary`, and `event-subject.ejs`; assert each
      label appears and `/\.onion\b/` matches none of the outputs.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm test -w app`; expect PASS (fix only assertions that pinned the
      old two-source shape).
- [ ] **Step 5: Commit** `feat(app): label the new leak sources in reports and exports`.

### Task 11: Customer Dark web page

**Files:**

- Modify: `app/src/routes/darkweb.js`, `app/src/views/dark-web.ejs`
- Test: `app/tests/darkweb-route.test.js`

**Interfaces:**

- Consumes: `leakSourceLabel`, `LEAK_SOURCES`.
- Page behaviour per spec 7.7: query `source` (one of `LEAK_SOURCES`, else ignored) and
  `q` (2 to 200 chars) filter the customer's own open mentions; search matches
  `excerpt` or `matchedTerms` with an escaped case-insensitive regex; rows show "Open"
  (`rel="noopener noreferrer"`, `target="_blank"`) only when `link` exists and its host
  is not onion; onion and legacy rows show "Onion source"; no row prints `sourceRef`;
  the coverage line shows counts of enabled sources by kind; the RansomLook credit line
  shows when any listed mention has source `ransomware`. `DarkwebPage` is no longer read
  by this route.

- [ ] **Step 1: Write the failing tests**: another user's mention never appears; `?q=`
      finds an own mention by excerpt and does not find a stored page that matches no
      mention; `?source=telegram` filters; the HTML contains no `.onion` even when a stored
      page and an old-style mention carry one (insert the old mention directly with a raw
      onion `sourceRef`); the Telegram row links `https://t.me/acmeleaks/42`; the credit
      line appears with a ransomware mention and not without.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** in the existing Ops Center classes (`tw-panel`, `tw-list`,
      `tw-chip`, `tw-inline-form`); the source filter is a `<select>` in the search form.
- [ ] **Step 4: Run** the route test plus `tests/contrast.test.js` and
      `tests/agency-words.test.js`; expect PASS.
- [ ] **Step 5: Commit** `feat(app): dark web page shows only the customer's own matches`.

### Task 12: Admin sources and search pages

**Files:**

- Create: `app/src/routes/admin.js`, `app/src/views/admin/sources.ejs`,
  `app/src/views/admin/search.ejs`
- Modify: `app/src/app.js` (mount `routes/admin.js` on the Task 1 stub)
- Test: `app/tests/admin-sources.test.js`

**Interfaces:**

- Consumes: `detectKind` (Task 3), `requireAdmin` (Task 1).
- Routes (all behind `requireAuth` + `requireAdmin`; POSTs pass `originCheck` already
  mounted app-wide; responses are HTML with redirect-after-POST):

  - `GET /admin/sources`: list with kind, title, enabled, last read (`lastCrawledAt`),
    `lastItems`, items kept (`DarkwebPage.countDocuments({ sourceUrl })`), `lastError`
    and `lastErrorAt`; the add form; the rules note (spec 7.8, written in plain sentences).
  - `POST /admin/sources`: body `url`, optional `title` (max 120). `detectKind` errors
    re-render with the message and status 400; duplicates give "That source is already
    in the list."; else create with `nextReadAt: now`, `addedBy`.
  - `POST /admin/sources/:id/enable` and `/disable`.
  - `POST /admin/sources/:id/delete`: refuses `builtin` (400); else deletes the source
    and its `DarkwebPage` rows.
  - `GET /admin/search?q=`: 2 to 200 chars, escaped regex over title and body of all
    items, 50 newest, with title, kind label, date, excerpt (raw) and `pageUrl`.

- [ ] **Step 1: Write the failing tests**: admin sees the built-in RansomLook row;
      adding `https://t.me/acmeleaks` creates a telegram source with `channel: "acmeleaks"`;
      adding `https://t.me/+abc` shows the private-channel message with 400; deleting the
      built-in row gives 400; deleting a web source removes its pages; disable then enable
      flips `enabled`; **Review Focus 3**: `/admin/search?q=acme` shows a stored item's raw
      onion link while `/dark-web` for the matching customer does not; a non-admin gets 404
      on every route above, GET and POST; a POST with a foreign `Origin` gets 403.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the admin tests plus the guard tests; expect PASS.
- [ ] **Step 5: Commit** `feat(app): admin pages for sources and full search`.

### Task 13: Tor container, removals and docs

**Files:**

- Create: `deploy/tor/Dockerfile`, `deploy/tor/torrc`
- Modify: `deploy/docker-compose.yml`, `deploy/README.md`, `app/README.md`,
  `app/package.json` (drop `seed:sources`), `CLAUDE.md` (one line under v2 status)
- Delete: `app/scripts/darkweb_crawl.py`, `app/scripts/seed-sources.js`,
  `app/data/darkweb-sources.json`, `deploy/systemd/threat-watcher-crawl.service`,
  `deploy/systemd/threat-watcher-crawl.timer`
- Test: `app/tests/deploy-tor.test.js`

**Interfaces:**

- `deploy/tor/Dockerfile`: `FROM debian:bookworm-slim`, `apt-get install -y --no-install-recommends tor`,
  copy `torrc` to `/etc/tor/torrc`, `USER debian-tor`, `CMD ["tor", "-f", "/etc/tor/torrc"]`.
- `torrc` lines exactly as spec 7.9, plus `DataDirectory /var/lib/tor`.
- Compose service `tor`: `build: { context: ., dockerfile: tor/Dockerfile }` relative to
  `deploy/` (check the existing `app` build context and match its style),
  `restart: unless-stopped`, `networks: [internal]`, no `ports`, healthcheck
  `["CMD-SHELL", "bash -c 'echo > /dev/tcp/127.0.0.1/9050'"]`; `app` gets
  `TOR_SOCKS_URL: socks5://tor:9050` and `depends_on: [mongo, tor]`.

- [ ] **Step 1: Write the failing test** `deploy-tor.test.js`: read
      `deploy/docker-compose.yml` as text and assert a `tor:` service exists, the tor service
      block has no `ports:` key, the app environment has `TOR_SOCKS_URL: socks5://tor:9050`;
      read `deploy/tor/torrc` and assert it contains `SocksPolicy reject *`, `ORPort 0`,
      `ExitRelay 0`; assert `app/scripts/darkweb_crawl.py` does not exist.
- [ ] **Step 2: Run** and see it fail.
- [ ] **Step 3: Implement** the files and deletions (`git rm` the five paths). README
      sections: what the tor service is, `docker compose logs tor` and the SOCKS health
      check, that sources are added on `/admin/sources` by an account in `ADMIN_EMAILS`, the
      safety rules, and RansomLook's CC BY 4.0 credit.
- [ ] **Step 4: Run** the test; if Docker is running on the Mac, also
      `docker compose -f deploy/docker-compose.yml config >/dev/null` and
      `docker build -f deploy/tor/Dockerfile deploy/tor`; otherwise record "not verified".
- [ ] **Step 5: Commit** `build: Tor container for onion sources; drop the Python crawler`.

### Task 14: Gates and local check

- [ ] **Step 1:** From the repo root, each must pass:
      `npm run lint >/dev/null || { echo LINT FAIL; exit 1; }`, `npm run typecheck`,
      `npm test`, `npm audit --audit-level=high`. On a mongodb-memory-server port clash,
      rerun once before chasing it.
- [ ] **Step 2:** Local boot. Start mongod from the cached binary and the app on port 3100
      (see the project memory; port 3000 may be another app). Env: `ADMIN_EMAILS` = the demo
      account, `RANSOMLOOK_ENABLED=false`, no `TOR_SOCKS_URL`. With a one-off script in the
      scratchpad, call `readSource` on a ransomlook row with a stub reader serving the
      fixture, for a demo domain named in it. In the browser: `/dark-web` shows the mention,
      its label and the credit line; `/admin/sources` shows the RansomLook row's health and
      the onion row's "tor_not_configured" error after adding an onion source.
- [ ] **Step 3:** Only if Docker is running: build `deploy/tor/Dockerfile`, run it on a
      private Docker network with a throwaway `node:22` container on the same network, and
      fetch the Tor Project's public onion homepage through `socks5://tor:9050` with
      undici's `Socks5ProxyAgent`. Otherwise record "Tor path not verified live".
- [ ] **Step 4:** Report: verified by tests, verified by the local boot, not verified
      (VPS, live Telegram and RansomLook reads, live Tor if Docker was off).
