# Account and Connectors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give each customer a Settings area (profile, sign-in, connectors, account), real email through SMTP, and alert delivery to email, Slack, Teams, Discord and signed webhooks, following the v2 alert rules.

**Architecture:** Server-rendered Settings pages in one new router. Outbound messages go through two layers: pure formatters (event list → message per connector kind) and senders (email via nodemailer, HTTP via one SSRF-guarded `safePost`). A pure delivery planner decides what each connector gets now, in the digest, or never; a 60-second in-process job runs the planner, records one `deliveries` row per event and connector (the idempotency key), and sets `events.alertedAt` once every wanting connector has a row.

**Tech Stack:** Node 22, Express 4, EJS, MongoDB/mongoose, zod 4, undici 8, nodemailer (the one new dependency), `node --test`.

**Spec:** `docs/superpowers/specs/2026-11-01-ops-center-account-sources-design.md` sections 6.2, 6.3 and 8a; alert mechanics in `docs/superpowers/specs/2026-10-30-threat-watcher-v2-design.md` section 7.5 (and 7.3's baseline rule).

## Global Constraints

- Email goes only to the account's verified address, never to a free field ("a free field plus Send test is an open relay", v2 7.5).
- Without `SMTP_URL` mail is logged, not sent; in production the log line never contains tokens or links (v2 7.5). `MAIL_FROM` is required when `SMTP_URL` is set (spec 6.3).
- New runtime dependency allowed: `nodemailer` only. Pin the newest release that is at least 14 days old and passes `npm audit --audit-level=high` (spec 7).
- Every outbound connector request goes through the page-fetch SSRF guard: resolve, refuse private and reserved addresses, pin the connection to the vetted IP; no redirects for webhooks (spec 6.3).
- Slack URLs must be `https://hooks.slack.com/services/…`; Discord `https://discord.com/api/webhooks/…` or `discordapp.com`; Teams any `https://` host; generic webhook any public `https://` host (spec 6.3, v2 7.5).
- Webhook URLs and secrets are masked after save (last 4 characters), never logged, never rendered back in full (spec 6.3).
- Connectors need a verified account; at most 10 per account; Send test at most 5 per connector per hour (spec 8a, 6.3).
- High and critical go out within about a minute; medium and low in a daily digest at 08:00 in the customer's time zone; "everything immediately" mode per connector; one message per domain per 5 minutes; an open sighting re-notified at most every 4 hours; one immediate retry; failures recorded on the connector (v2 7.5).
- Delivery is tracked per connector (`deliveries`, unique on event and connector); existing events are marked delivered without sending when delivery first ships (spec 8a).
- Baseline events (`payload.baseline: true`) never alert one by one; each domain's baseline produces one "watch started" summary (v2 7.3).
- Profile fields at most 80 characters, trimmed; time zone must be an IANA name (`Intl.supportedValuesOf("timeZone")` plus `UTC`); times in the app stay UTC (spec 6.2).
- Email change: confirmation link to the new address valid 24 h, notice to the old one, applies only on confirm, bumps the session version; a taken address gets the same response as success and its owner a "someone tried to use your address" mail (spec 6.2).
- Password change: current password required, new 10–128 characters, bumps session version and re-issues this session (spec 6.2).
- Account deletion: typed email plus password; deletes the user and every row they own; a confirmation email afterwards (spec 6.2, 8a).
- The Ops Center look and the guard tests from Plan 1 apply to every new page: no text under 12 px, AA contrast, no agency words.
- Four gates stay green; gate chains abort on failure (CLAUDE.md).

## Review Focus

1. A customer saves a webhook that resolves to `127.0.0.1`, `169.254.169.254` or a private range, or that redirects there. Expect the save or the send to be refused and nothing sent. Pinned in `tests/connector-send.test.js` (Task 6).
2. The delivery job runs twice over the same events, or the process restarts mid-run. Expect no second message for a delivered event and no lost event. Pinned in `tests/delivery-job.test.js` (Task 7).
3. Delivery ships on an account with weeks of history. Expect nothing old to be sent. Pinned in `tests/delivery-job.test.js` (Task 7).
4. A customer in `Asia/Kolkata` (+5:30) or `America/New_York` across the DST change. Expect exactly one digest per local day, at 08:00 local. Pinned in `tests/delivery-plan.test.js` (Task 7).
5. Changing the email to an address another account uses. Expect the same response as success, the other owner warned, nothing about the other account revealed. Pinned in `tests/settings-signin.test.js` (Task 3).

---

## File map

| File                                                                                  | Responsibility                                                                                |
| ------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `app/src/lib/mailer.js`                                                               | nodemailer transport or log-only; `send({ to, subject, text, html, headers })`                |
| `app/src/lib/mail-templates.js`                                                       | Every customer email as `{ subject, text, html }`                                             |
| `app/src/config.js`                                                                   | `MAIL_FROM`, `SMTP_URL` rule                                                                  |
| `app/src/models/user.js`                                                              | `name`, `company`, `jobTitle`, `pendingEmail`, `emailChangeTokenHash`, `emailChangeExpiresAt` |
| `app/src/models/connector.js`, `app/src/models/delivery.js`, `app/src/models/meta.js` | New collections                                                                               |
| `app/src/services/account.js`                                                         | Profile, email change, password change, deletion                                              |
| `app/src/services/connectors.js`                                                      | Validation by kind, masking, secrets, default email connector                                 |
| `app/src/services/alerts/format.js`                                                   | Formatters per kind                                                                           |
| `app/src/services/alerts/send.js`                                                     | `safePost`, `sendTo(connector, message)`                                                      |
| `app/src/services/alerts/plan.js`                                                     | Pure delivery planner                                                                         |
| `app/src/services/alerts/job.js`                                                      | The 60-second delivery job, epoch back-fill, digest                                           |
| `app/src/services/watch/http.js`                                                      | Export `guardHost` (already written)                                                          |
| `app/src/routes/settings.js`                                                          | `/settings/*` pages and `/unsubscribe/:token`                                                 |
| `app/src/views/settings/*.ejs`                                                        | Profile, sign-in, connectors, account, shared sub-nav                                         |
| `app/src/nav.js`                                                                      | "Settings" and "Connectors" become real links                                                 |
| `app/src/server.js`                                                                   | Starts the delivery job                                                                       |

---

### Task 1: Real email and the template set

**Files:**

- Modify: `app/src/lib/mailer.js`, `app/src/config.js`, `app/src/services/auth.js` (use templates), `app/package.json`, `app/.env.example`, `app/tests/mailer-smtp.test.js`
- Create: `app/src/lib/mail-templates.js`, `app/tests/mail-templates.test.js`

**Interfaces:**

- Produces: `mailer.send({ to: string, subject: string, text: string, html?: string, headers?: Record<string,string> }) -> Promise<void>`; `mailer.setTransport(t)` (tests only); `mailer.outbox`, `mailer._reset()` unchanged. Templates, each returning `{ subject, text, html }`: `verifyEmail({ link })`, `resetPassword({ link })`, `accountExists({ baseUrl })`, `emailChangeConfirm({ link, newEmail })`, `emailChangeNotice({ newEmail })`, `emailTaken()`, `passwordChanged()`, `accountDeleted()`, `connectorTest({ connectorName })`. Alert and digest templates come in Task 6 (`format.js`).

- [ ] **Step 1: Write the failing tests.**
      `mail-templates.test.js`: every template returns a non-empty `subject`, a `text` part, and an `html` part containing `THREAT WATCHER`; `verifyEmail({ link: "https://x/verify/T" }).text` contains the link; the html escapes `<script>` passed in `newEmail`; no template output matches the agency-words regex from `tests/agency-words.test.js`.
      `mailer-smtp.test.js` (replace the old "stays log-only" test): with `SMTP_URL` and `MAIL_FROM` set and `mailer.setTransport(nodemailer.createTransport({ jsonTransport: true }))`, `send()` returns after the transport receives one message whose `from` is `MAIL_FROM`, `to` is the address, and which has both `text` and `html`; with `SMTP_URL` unset the message only lands in `outbox`. A config test: `SMTP_URL` set without `MAIL_FROM` fails `schema.safeParse` with an issue on `MAIL_FROM`.
- [ ] **Step 2: Run, expect FAIL** (`node --test tests/mail-templates.test.js tests/mailer-smtp.test.js`).
- [ ] **Step 3: Implement.** Add `nodemailer` (exact version, see Global Constraints). `config.js`: `MAIL_FROM: z.string().optional()` plus a `superRefine` requiring it when `SMTP_URL` is set. `mailer.js`: build the transport from `SMTP_URL` once (lazily), always push to `outbox` in test, log `{ to, subject }` only in production. `mail-templates.js`: one small HTML wrapper (inline styles, Ops colours `#05080d`/`#e3f2f8`/`#4fc3e8`, the wordmark as text, readable with images off; no SVG, since Gmail strips it). `auth.js` switches its three messages to templates; their tests still read links from `outbox[n].text`.
- [ ] **Step 4: Run, expect PASS**; run the app suite (auth tests read links from `text`).
- [ ] **Step 5: Commit** `feat(app): real email through SMTP and one template set`.

### Task 2: Settings shell and the profile page

**Files:**

- Create: `app/src/routes/settings.js`, `app/src/views/settings/_nav.ejs`, `app/src/views/settings/profile.ejs`, `app/src/services/account.js`, `app/tests/settings-profile.test.js`
- Modify: `app/src/models/user.js`, `app/src/app.js` (mount `/settings`), `app/src/nav.js`

**Interfaces:**

- Produces: router mounted at `/settings` with `requireAuth`; `GET /settings` → 302 `/settings/profile`; `_nav.ejs` takes `{ section: "profile"|"sign-in"|"connectors"|"account" }`. `account.updateProfile(user, { name, company, jobTitle, timezone }) -> Promise<void>` (zod-validated in the route: each optional, trimmed, ≤ 80; `timezone` ∈ `new Set([...Intl.supportedValuesOf("timeZone"), "UTC"])`). Nav: section "Account" lists `Connectors` (`/settings/connectors`, id `connectors`) and `Settings` (`/settings/profile`, id `settings`); no `soon` items remain.

- [ ] **Step 1: Write the failing test** `settings-profile.test.js`: signed-out GET `/settings/profile` → 302 to `/login?next=…`; signed in → 200 with the four fields and the sub-nav; POST valid values → 302 back with `?saved=1` and the user row updated; POST `timezone=Mars/Olympus` → 400 page with the message "Choose a time zone from the list." and no change; POST an 81-character `name` → 400; the sidebar shows links to `/settings/connectors` and `/settings/profile` and no "Soon".
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the router, the profile form (time zone as a `<select>` of the IANA list, current value selected; the page shows the current UTC offset next to it), the user fields, and the nav change. Page styling follows Plan 1 patterns (`.tw-panel`, `.tw-frame` on the main form panel, labels, 12 px floor).
- [ ] **Step 4: Run, expect PASS**, plus `agency-words`, `type-floor`, `contrast`.
- [ ] **Step 5: Commit** `feat(app): settings area and profile page`.

### Task 3: Change email and change password

**Files:**

- Create: `app/src/views/settings/sign-in.ejs`, `app/tests/settings-signin.test.js`
- Modify: `app/src/services/account.js`, `app/src/routes/settings.js`, `app/src/models/user.js`

**Interfaces:**

- Produces: `account.startEmailChange(user, { newEmail, password }) -> Promise<"sent"|"bad_password">` (returns `"sent"` for a taken address too); `account.confirmEmailChange(token) -> Promise<boolean>`; `account.changePassword(user, { current, next }) -> Promise<"ok"|"bad_password">`. Routes: `GET /settings/sign-in`, `POST /settings/sign-in/email`, `GET /settings/email/confirm/:token` (works signed out), `POST /settings/sign-in/password`. Token: 32 random bytes base64url, sha256 stored, 24 h TTL (reuse `createToken`/`hashToken` by exporting them from `services/auth.js`).

- [ ] **Step 1: Write the failing tests** `settings-signin.test.js`:
  - wrong current password → 400 "Your current password is wrong.", nothing mailed;
  - change to a free address → confirmation mail to the new address (link `/settings/email/confirm/<token>`) and a notice to the old one; email unchanged until the link is opened; opening it sets the email, clears `pendingEmail`, bumps `sessionVersion`; a second open of the same link → "This link has expired or was already used.";
  - change to an address another account uses → identical response and status to the free case, no confirmation mail, the other account gets the `emailTaken()` mail, the pending change is not stored;
  - an expired link (25 h) → refused;
  - password change: wrong current → 400; right → `sessionVersion` + 1, this client still signed in (GET `/` 200), a second client with the old cookie → redirected to `/login`; a "password changed" mail is sent; new password shorter than 10 → 400.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Rate limits per user: email change 5 per hour, password change 10 per hour (`rateLimit` with key `user:<id>:<action>`). Re-issue the session by setting `session.sv` to the new version and saving. Responses use the Plan 1 banner styles (`role="status"` / `role="alert"`).
- [ ] **Step 4: Run, expect PASS**; run the app suite.
- [ ] **Step 5: Commit** `feat(app): change email with confirmation and change password`.

### Task 4: Delete the account

**Files:**

- Create: `app/src/views/settings/account.ejs`, `app/tests/settings-account.test.js`
- Modify: `app/src/services/account.js`, `app/src/routes/settings.js`

**Interfaces:**

- Produces: `account.deleteAccount(user, { typedEmail, password }) -> Promise<"deleted"|"mismatch">`; `POST /settings/account/delete`.

- [ ] **Step 1: Write the failing test** `settings-account.test.js`: seed two users each with a domain, sighting, event, mention, connector and delivery; user A posts the wrong typed email → 400 "Type your sign-in email exactly to confirm.", nothing deleted; wrong password → 400; right both → 302 to `/login?deleted=1`, A's rows gone from all seven collections, B's rows untouched, A's old cookie no longer works, an `accountDeleted()` mail went to A's address.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `deleteMany` per collection then the user row; the page explains what is deleted in one sentence and uses `.tw-btn-danger`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): delete account and all its data`.

### Task 5: Connectors: model, page, validation

**Files:**

- Create: `app/src/models/connector.js`, `app/src/services/connectors.js`, `app/src/views/settings/connectors.ejs`, `app/tests/connectors.test.js`
- Modify: `app/src/models/index.js`, `app/src/routes/settings.js`, `app/src/services/auth.js` (create the email connector at sign-up)

**Interfaces:**

- Produces: model `Connector { userId, kind: "email"|"slack"|"teams"|"discord"|"webhook", name, url, secret, minSeverity: "low"|"medium"|"high"|"critical" (default "high"), mode: "standard"|"immediate" (default "standard"; the page labels `immediate` as "Everything immediately", the spec's name), enabled (default true), verifiedAt, lastDeliveredAt, lastDigestAt, lastError, lastErrorAt }`, index `{ userId: 1 }`.
  `connectors.validateTarget(kind, url) -> { ok: true } | { ok: false, message: string }` (scheme and host rules from Global Constraints; URL ≤ 2048).
  `connectors.mask(url) -> string` (`"https://hooks.slack.com/…/abcd"`: scheme, host, ellipsis, last 4).
  `connectors.ensureEmailConnector(userId) -> Promise<Connector>` (idempotent).
  `connectors.newSecret() -> string` (32 random bytes, base64url).
  Routes: `GET /settings/connectors`, `POST /settings/connectors` (add), `POST /settings/connectors/:id` (update `name`, `minSeverity`, `mode`, `enabled`), `POST /settings/connectors/:id/delete` (refused for `email`).

- [ ] **Step 1: Write the failing tests** `connectors.test.js`:
  - `validateTarget`: `slack` accepts `https://hooks.slack.com/services/T/B/X`, refuses `http://hooks.slack.com/…` and `https://evil.example/services/…`; `discord` accepts both hosts with `/api/webhooks/`; `teams` accepts any `https://`; `webhook` refuses `http://`, `ftp://`, an IP literal in a private range, and a 2049-character URL.
  - `mask("https://hooks.slack.com/services/T0/B0/abcd1234")` → `"https://hooks.slack.com/…/1234"`.
  - Page: an unverified user sees the page but POST add → 403 page "Verify your email before adding connectors."; a verified user adds Slack → row stored, page shows only the masked URL (the full URL appears nowhere in the HTML); adding a webhook shows its secret once in a banner, and a reload no longer shows it; the 11th connector → 422 "You can have up to 10 connectors."; deleting the email connector → 400; another user's connector id → 404; the email connector exists after sign-up.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** The page lists connectors as rows (kind, name, masked target, lowest severity, mode, on/off, last delivery or last error with time, Send test, Remove) with an "Add connector" form; the per-kind help (3–4 clicks to create the webhook on Slack, Teams Workflows, Discord) sits in a `<details>`; the webhook help shows the signature header names and a 10-line Node verification example in a `<pre>`. Validate on save with `validateTarget`; DNS-level SSRF is enforced at send time (Task 6).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): connectors page with validation and masked secrets`.

### Task 6: Formatters, safe sending and Send test

**Files:**

- Create: `app/src/services/alerts/format.js`, `app/src/services/alerts/send.js`, `app/tests/alert-format.test.js`, `app/tests/connector-send.test.js`
- Modify: `app/src/services/watch/http.js` (export `guardHost`), `app/src/routes/settings.js` (`POST /settings/connectors/:id/test`)

**Interfaces:**

- Consumes: Task 1 `mailer.send`, Task 5 `Connector`.
- Produces: `format(kind, { type: "alert"|"digest"|"baseline"|"test", user, domain, events, baseUrl }) -> { email?: {subject,text,html}, body?: object }`;
  `safePost(url, body, { headers?, fetchImpl?, resolver? }) -> Promise<{ ok: boolean, status?: number, error?: string }>` (guard → pinned dispatcher → POST JSON, `redirect: "manual"` treated as failure, 10 s timeout, one immediate retry on network error or 5xx, Discord/Slack `429` honoured once if `retry_after` ≤ 5 s);
  `sendTo(connector, user, message, deps) -> Promise<{ ok, error? }>` (email → `mailer.send` to `user.email` with `List-Unsubscribe` and `List-Unsubscribe-Post` headers; webhook → adds `X-ThreatWatcher-Timestamp` and `X-ThreatWatcher-Signature: sha256=<hex>` = HMAC-SHA256(secret, `${timestamp}.${rawBody}`); others → `safePost`); updates `lastDeliveredAt` or `lastError`/`lastErrorAt` on the connector.

- [ ] **Step 1: Write the failing tests.**
      `alert-format.test.js` (fixtures: one domain, 60 events of mixed severity with full sighting facts):
  - Slack: `body.text` non-empty; `body.blocks.length ≤ 50`; every section text ≤ 3000 characters; a note says how many events were left out when truncated.
  - Teams: `body.type === "message"`, one attachment with `contentType: "application/vnd.microsoft.card.adaptive"`; `JSON.stringify(body).length < 28 * 1024`.
  - Discord: `body.content` non-empty; `embeds.length ≤ 10`; each `description.length ≤ 4096`.
  - Webhook: `body.version === 1`, `body.events[0]` carries `kind`, `severity`, `at`, `lookalike`, and a deep `link` to `/domains/<id>`.
  - Email alert: subject names the domain and the worst severity; text contains the lookalike, registrar, registration date, IP, certificate issuer and the deep link (v2 7.5 "Content").
  - Digest subject carries counts by severity, e.g. `"Daily digest: 2 medium, 5 low"`.
  - No output contains an onion address even when an event payload has one (spec owner decision on source links).
    `connector-send.test.js`:
  - `safePost` to a host whose resolver answers `127.0.0.1` → `{ ok: false, error: "private_target" }` and the fake fetch is never called; same for `169.254.169.254`;
  - a `302` response → `{ ok: false, error: "redirect" }`, not followed;
  - a `500` then `200` → one retry, `ok: true`; two `500`s → `ok: false`, connector `lastError` set;
  - webhook signature verifies with the documented algorithm;
  - email `sendTo` ignores any URL and mails `user.email` only;
  - `POST /settings/connectors/:id/test` six times in an hour → the sixth is 429; a success sets `verifiedAt`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** per Interfaces. `safePost` reuses `guardHost` and `makePinnedDispatcher` from `http.js`, and undici's `fetch` (Plan 0 gotcha: never the built-in fetch with an undici 8 dispatcher). Never log a URL or secret; log the connector id and kind.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): alert formatters, SSRF-guarded sending and Send test`.

### Task 7: The delivery planner, job and digest

**Files:**

- Create: `app/src/models/delivery.js`, `app/src/models/meta.js`, `app/src/services/alerts/plan.js`, `app/src/services/alerts/job.js`, `app/tests/delivery-plan.test.js`, `app/tests/delivery-job.test.js`
- Modify: `app/src/models/index.js`, `app/src/models/event.js` (index `{ alertedAt: 1, at: 1 }`), `app/src/server.js`, `app/src/routes/settings.js` (`GET`/`POST /unsubscribe/:token`)

**Interfaces:**

- Consumes: Task 6 `format`, `sendTo`; Task 5 `Connector`, `ensureEmailConnector`.
- Produces: `Delivery { eventId, connectorId, userId, domainId, sightingId, status: "pending"|"sent"|"failed"|"skipped"|"suppressed"|"digest", at, error }`, unique `{ eventId: 1, connectorId: 1 }`. `Meta { key (unique), value }`.
  `plan({ events, domains, connectors, sent, now, timezone }) -> { immediate: Array<{connectorId, domainId, eventIds}>, digest: Array<{connectorId, eventIds}>, skip: Array<{connectorId, eventId, status: "skipped"|"suppressed"}> }`, pure. Rules, in order:

  1. below the connector's `minSeverity` → `skipped`;
  2. `payload.baseline` → not alerted alone; when the domain's baseline is complete (`domain.baselineDoneAt` set), all its baseline events go out as one `baseline` message per connector (counts by severity);
  3. an earlier `sent` delivery for the same sighting and connector within 4 h → `suppressed`;
  4. high/critical, or `mode: "immediate"` → `immediate`, unless a message for this connector and domain was sent within 5 minutes (then held to the next run);
  5. otherwise → `digest`, sent when the user's local time is past 08:00 and the connector's `lastDigestAt` is before today's local 08:00.
     `domains` is a `Map<domainId, { name, baselineDoneAt }>`; `sent` is the recent `sent` deliveries for these connectors (last 4 h).
     `createDeliveryJob({ now?, intervalMs = 60_000, deps }) -> { start, stop, tick }`; `unsubscribeToken(userId) -> string` (HMAC of the id with `SESSION_PASSWORD`).

- [ ] **Step 1: Write the failing tests.**
      `delivery-plan.test.js` (pure, fixed clocks): each rule above with one case; a medium event in `standard` mode at 07:59 local is held and at 08:00 goes to `digest`; `Asia/Kolkata` gets its digest at 02:30 UTC; `America/New_York` gets it at 12:00 UTC on 2026-11-02 and 13:00 UTC on 2026-11-03 (DST ends 2026-11-01), exactly once per local day; a connector `enabled: false` gets nothing.
      `delivery-job.test.js` (mongodb-memory-server, fake senders recording calls):
  - first `tick()` on a database with 20 old events → zero sends, all 20 get `alertedAt`, `Meta` `deliveryEpoch` written;
  - a new critical event → one send per enabled connector within one `tick()`; a second `tick()` sends nothing more;
  - a sender that throws on the first call and succeeds on retry → one `sent` row; a sender that always fails → `failed` row, connector `lastError` set, other connectors still got theirs, the event gets `alertedAt`;
  - a `pending` row older than 10 minutes (simulated crash before send) is sent on the next tick;
  - `POST /unsubscribe/<token>` turns the email connector off; a wrong token → 404.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** The job: on first run, if `Meta.deliveryEpoch` is missing, set it to now and `updateMany({ alertedAt: null }, { alertedAt: now })` with no sends. Each tick: load events with `alertedAt: null` (limit 500, oldest first) with their domains and sightings; group by user; `ensureEmailConnector`; run `plan`; for each send, insert `pending` delivery rows first (the unique index makes a racing second run a no-op), send, then mark `sent`/`failed`; write `skipped`/`suppressed`/`digest` rows directly; when a digest goes out, convert that connector's `digest` rows to `sent` and set `lastDigestAt` (stored on the connector); finally set `alertedAt` on events whose every enabled connector has a row with status other than `pending` or `digest`. `server.js` starts the job after the scheduler and stops it on shutdown.
- [ ] **Step 4: Run, expect PASS**; run the app suite.
- [ ] **Step 5: Commit** `feat(app): alert delivery with digests, grouping and per-connector tracking`.

### Task 8: Live check, docs and the whole-branch review

**Files:**

- Modify: `app/README.md` (SMTP setup with a transactional provider, SPF/DKIM note, `MAIL_FROM`, connectors), `app/.env.example`, `CLAUDE.md` (Plan 2 notes)

- [ ] **Step 1: Gates** from the repo root, each aborting on failure: lint, typecheck, format check, `npm test`, `npm audit --audit-level=high`.
- [ ] **Step 2: Live check** on :3100 with the seed account. Without SMTP: change profile, start an email change (link appears in the log), change password (other browser signed out), add a Slack connector with a fake URL and press Send test (expect a recorded error, no crash), add a webhook pointed at a local `nc -l` or a request-bin on a public host if available, otherwise confirm the private-address refusal; run the seed, open the dashboard, wait one minute, and confirm in the log that the critical seed events produced one delivery attempt per connector and nothing for old events. Check every Settings page at 1440 px and 375 px (no sideways scroll, 12 px floor).
- [ ] **Step 3: Seed update.** `scripts/seed-demo.js` creates the default email connector and marks seeded events as delivered, so running the seed never mails anyone; add a disabled sample Slack connector so the page has two rows.
- [ ] **Step 4: Docs**, then commit `docs: email, settings and connectors`.
- [ ] **Step 5: Whole-branch review** on the most capable model; fix Critical and Important test-first; ledger the minors.
