# Ops Center Look Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle the whole `app/` interface as the film-style "Ops Center" (dark only, techno headings, self-hosted fonts, a custom radar emblem, a Zulu clock, case labels and a calm "new since your last visit" highlight) without losing the accessibility and worst-first behaviour of the last polish.

**Architecture:** Server-rendered EJS as today. All look lives in `app/src/public/css/styles.css` tokens and a few shared partials; behaviour lives in `app/src/lib/view-helpers.js` (pure, unit-tested) and two small route changes. Fonts are vendored WOFF2 files served by `express.static`; the Google Fonts origin leaves the CSP.

**Tech Stack:** Node 22, Express 4, EJS, plain CSS, `node --test`, mongodb-memory-server for route tests.

**Spec:** `docs/superpowers/specs/2026-11-01-ops-center-account-sources-design.md` (section 6.1, plus sections 2, 5, 7). It builds on `docs/superpowers/specs/2026-10-30-threat-watcher-v2-design.md`.

## Global Constraints

- Never use the FBI, CIA or any government name, seal, badge, motto or classification marking, and never suggest a government connection (spec 2, 5).
- Anti-goals: no scanlines, flicker, fake typing, glitch text, looping radar animation, neon glow on everything, or techno type in sentences (spec 5).
- WCAG 2.2 AA: text 4.5:1, non-text 3:1, keyboard use of every control, severity never by colour alone (spec 7).
- One dark theme; the light theme is removed, not kept half-working (spec 4).
- Fonts are vendored WOFF2 under `app/src/public/fonts/` with their OFL licences; no request to Google; CSP gains no origin and loses the Google ones (spec 6.1, 7).
- Minimum text size 12 px, table headers included (spec 6.1).
- No new runtime dependency in this plan (spec 7).
- Keep from the last polish: worst-first order, default tab, severity as a word, phone layout, focus rings, skip link, ARIA tabs, failure-aware row actions (spec 6.1).
- The four gates stay green: `npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high`; gate chains abort on failure (`cmd >/dev/null || { …; exit 1; }`, CLAUDE.md).
- Prettier never touches `.ejs` (CLAUDE.md).

## Review Focus

1. A token change silently drops a text or severity pair below AA. Expect the build to fail. Pinned by `tests/contrast.test.js` (Task 2).
2. A future edit or copy line slips in an agency word ("Bureau", "TOP SECRET"…). Expect a failing test. Pinned by `tests/agency-words.test.js` (Task 6).
3. A customer with many domains, or one who deletes a domain, sees case numbers shift. Expect "TARGET" numbers to follow creation order and keep their value. Pinned in `tests/view-helpers.test.js` and `tests/domain-page.test.js` (Task 4).
4. Someone who browses for an hour sees every event marked "new", or nothing ever marked. Expect "new" to mean "since the previous visit", a visit ending after 30 idle minutes. Pinned by `touchVisit` unit tests (Task 5).
5. A font file is missing or served with the wrong type, so pages fall back to system fonts unnoticed. Expect every `@font-face` URL to resolve with `font/woff2`. Pinned in `tests/fonts.test.js` (Task 1).

---

## File map

| File                                                                                                   | Responsibility                                                                                  |
| ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `app/src/public/fonts/*.woff2`, `app/src/public/fonts/LICENSE-*.txt`, `app/src/public/fonts/README.md` | Vendored fonts, licences, provenance                                                            |
| `app/src/public/css/styles.css`                                                                        | `@font-face`, Ops tokens, grid, brackets, severity glyphs, highlight                            |
| `app/src/public/img/emblem.svg`                                                                        | Favicon and email-safe emblem                                                                   |
| `app/src/views/partials/emblem.ejs`                                                                    | Inline emblem SVG, one source for sidebar and sign-in                                           |
| `app/src/views/partials/head.ejs`                                                                      | Shared `<head>` bits: preload, stylesheet, favicon (used by `layout.ejs` and `auth/_frame.ejs`) |
| `app/src/views/layout.ejs`, `partials/sidebar.ejs`, `partials/topbar.ejs`, `auth/_frame.ejs`           | Shell: wordmark, clock, no theme toggle                                                         |
| `app/src/views/{dashboard,domains,domain,dark-web,error,placeholder}.ejs`                              | Page restyle and copy                                                                           |
| `app/src/lib/view-helpers.js`                                                                          | `caseLabel`, `fileNo`, `zuluNow` additions                                                      |
| `app/src/lib/visit.js`                                                                                 | `touchVisit` (pure)                                                                             |
| `app/src/models/user.js`                                                                               | `lastSeenAt`, `prevVisitAt`                                                                     |
| `app/src/models/domain.js`                                                                             | `target` (stable case number)                                                                   |
| `app/src/middleware/session.js`                                                                        | Calls `touchVisit` after loading the user                                                       |
| `app/src/routes/{dashboard,domains}.js`                                                                | Case numbers, `isNew` flags                                                                     |
| `app/src/app.js`                                                                                       | CSP font directives                                                                             |
| `app/src/public/js/app.js`                                                                             | Zulu clock tick; theme code removed                                                             |
| `app/PRODUCT.md`                                                                                       | Personality and anti-references updated                                                         |

---

### Task 1: Self-hosted fonts and a tighter CSP

**Files:**

- Create: `app/src/public/fonts/` (8 WOFF2 files, 3 licence files, `README.md`), `app/src/views/partials/head.ejs`, `app/tests/fonts.test.js`
- Modify: `app/src/app.js` (CSP directives), `app/src/views/layout.ejs`, `app/src/views/auth/_frame.ejs`, `app/src/public/css/styles.css` (top of file), `app/tests/app.test.js`

**Interfaces:**

- Produces: CSS families `"Chakra Petch"` (600, 700), `"JetBrains Mono"` (400, 500, 700), `"IBM Plex Sans"` (400, 500, 600); partial `partials/head` (takes no locals) rendered inside `<head>` by both shells.

- [ ] **Step 1: Write the failing tests**

`app/tests/fonts.test.js`:

```js
test("every @font-face url is a vendored woff2 served as font/woff2", async () => {
  const css = fs.readFileSync(path.join(__dirname, "../src/public/css/styles.css"), "utf8");
  const urls = [...css.matchAll(/url\("?(\/static\/fonts\/[^")]+\.woff2)"?\)/g)].map((m) => m[1]);
  assert.equal(urls.length, 8);
  // start createApp() on port 0, GET each url
  for (const u of urls) {
    const res = await fetch(base + u);
    assert.equal(res.status, 200, u);
    assert.match(res.headers.get("content-type"), /font\/woff2/, u);
  }
});
test("each vendored family ships its licence", () => {
  for (const f of [
    "LICENSE-chakra-petch.txt",
    "LICENSE-jetbrains-mono.txt",
    "LICENSE-ibm-plex-sans.txt",
  ])
    assert.ok(fs.existsSync(path.join(__dirname, "../src/public/fonts", f)), f);
});
```

Append to `app/tests/app.test.js`:

```js
test("CSP allows fonts from self only and pages load no Google Fonts", async () => {
  const res = await fetch(`${base}/login`);
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /font-src 'self'(;|$)/);
  assert.doesNotMatch(csp, /googleapis|gstatic/);
  assert.doesNotMatch(await res.text(), /fonts\.googleapis\.com/);
});
```

- [ ] **Step 2: Run them, expect FAIL** (`node --test tests/fonts.test.js tests/app.test.js`; 0 urls found, CSP still lists gstatic).

- [ ] **Step 3: Vendor the fonts.** In a scratch directory run `npm pack @fontsource/chakra-petch@5.3.0 @fontsource/jetbrains-mono@5.3.0 @fontsource/ibm-plex-sans@5.3.0`, extract, and copy `files/<family>-latin-<weight>-normal.woff2` for the weights in Interfaces plus each package's `LICENSE` (renamed `LICENSE-<family>.txt`). Write `fonts/README.md`: source packages and versions, the subset (latin), the refresh command.

- [ ] **Step 4: Wire them.** `@font-face` blocks at the top of `styles.css` (`font-display: swap`, `src: url("/static/fonts/…woff2") format("woff2")`). `partials/head.ejs` holds the two `<link rel="preload" as="font" type="font/woff2" crossorigin>` for Chakra Petch 600 and IBM Plex Sans 400, and the stylesheet link; both shells include it and drop the Google `<link>`. CSP: `style-src 'self' 'unsafe-inline'`, `font-src 'self'`. Check that `express.static` serves `.woff2` as `font/woff2` (it does via `mime`); if not, set it in `setHeaders`.

- [ ] **Step 5: Run the tests, expect PASS**, then the whole app suite.

- [ ] **Step 6: Commit** `feat(app): self-hosted fonts, CSP without Google Fonts`.

### Task 2: Ops Center tokens, dark only, and a contrast guard

**Files:**

- Modify: `app/src/public/css/styles.css`, `app/src/views/layout.ejs`, `app/src/views/partials/topbar.ejs`, `app/src/views/auth/_frame.ejs`, `app/src/public/js/app.js`
- Create: `app/tests/contrast.test.js`

**Interfaces:**

- Produces: tokens (all hex or `rgba`, never `oklch`, so the test can parse them) `--tw-bg-0`, `--tw-bg-1`, `--tw-bg-2`, `--tw-bg-3`, `--tw-line`, `--tw-line-strong`, `--tw-fg-0..3`, `--tw-accent`, `--tw-accent-fg`, `--tw-critical`, `--tw-warn`, `--tw-info`, `--tw-safe`, `--tw-grid`; classes `.tw-frame` (corner brackets), `.tw-display` (Chakra Petch label style); existing class names unchanged.

- [ ] **Step 1: Write the failing test** `app/tests/contrast.test.js`: parse `:root { … }` custom properties from `styles.css`, compute WCAG contrast (sRGB relative luminance), and assert:

```js
const TEXT = [
  ["fg-0", "bg-0"],
  ["fg-0", "bg-1"],
  ["fg-1", "bg-1"],
  ["fg-2", "bg-1"],
  ["fg-2", "bg-2"],
  ["fg-3", "bg-1"],
  ["accent", "bg-1"],
  ["critical", "bg-1"],
  ["warn", "bg-1"],
  ["info", "bg-1"],
  ["accent-fg", "accent"],
];
for (const [a, b] of TEXT) assert.ok(ratio(a, b) >= 4.5, `${a} on ${b}`);
for (const [a, b] of [
  ["line-strong", "bg-1"],
  ["accent", "bg-0"],
])
  assert.ok(ratio(a, b) >= 3, `${a} on ${b}`);
assert.doesNotMatch(css, /\[data-theme="light"\]/);
```

- [ ] **Step 2: Run, expect FAIL** (tokens are `oklch`, light block exists).
- [ ] **Step 3: Rewrite the token block** to the Ops palette from spec 6.1 (page `#05080d` family, panels slightly lifted and opaque, cyan `#4fc3e8` family accent, amber high, red critical, muted cyan-grey medium; `--tw-grid` at very low contrast). Remove `[data-theme="light"]`, the head theme script, the topbar toggle button and the theme code in `app.js` (keep the action helpers). Page background gets the 24 px grid (`background-image` on `body` only). Headings, tabs, buttons, nav and table headers use Chakra Petch; uppercase plus `letter-spacing: .06em–.12em` only for labels and buttons; body stays IBM Plex Sans; data stays mono; nothing under 12 px. `.tw-frame` draws two 10 px cyan corner brackets with `::before/::after`, no glow. Severity `::before` marker becomes a shape per level: critical diamond, high triangle, medium circle, low ring (`clip-path`), so shape also differs, not only colour. Write the measured ratios beside each token.
- [ ] **Step 4: Run the test, expect PASS**; run the app suite.
- [ ] **Step 5: Commit** `feat(app): Ops Center tokens, dark only, contrast guard`.

### Task 3: Radar emblem, favicon and wordmark

**Files:**

- Create: `app/src/views/partials/emblem.ejs`, `app/src/public/img/emblem.svg`
- Modify: `app/src/views/partials/sidebar.ejs`, `app/src/views/auth/_frame.ejs`, `app/src/views/partials/head.ejs`, `app/tests/app.test.js`

**Interfaces:**

- Produces: `<%- include("partials/emblem", { size: 28 }) %>` (inline SVG, `aria-hidden="true"`, `currentColor`-free so it keeps its cyan and amber); favicon at `/static/img/emblem.svg`.

- [ ] **Step 1: Write the failing test** (append to `app.test.js`): GET `/login` HTML contains `rel="icon" href="/static/img/emblem.svg"` and `THREAT WATCHER`, and does not contain the old shield path `M13 2 3 5v8`; GET `/static/img/emblem.svg` is 200 `image/svg+xml`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Draw the emblem** per spec 6.1 (outer ring, inner ring, four cross ticks, one sweep line, one amber contact dot), legible at 16 px (strokes ≥ 1.5 at 16 px), static. Sidebar and sign-in show it with the wordmark "THREAT WATCHER" (Chakra Petch 700) and "OPS // LIVE" (mono, 12 px) beneath; the sidebar wordmark links to `/`. `head.ejs` adds the favicon link.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): radar emblem, favicon and wordmark`.

### Task 4: Zulu clock and case labels

**Files:**

- Modify: `app/src/lib/view-helpers.js`, `app/src/models/domain.js` (`target`), `app/src/views/partials/topbar.ejs`, `app/src/public/js/app.js`, `app/src/routes/domains.js`, `app/src/views/domains.ejs`, `app/src/views/domain.ejs`, `app/tests/domain-page.test.js`
- Create: `app/tests/view-helpers.test.js`

**Interfaces:**

- Produces in `view-helpers.js`: `caseLabel(n: number) -> string` ("TARGET 01", two-digit pad, 100 → "TARGET 100"); `fileNo(id: ObjectId|string) -> string` ("TW-" + last 4 hex chars of the id, upper case); `zuluNow(d?: Date) -> string` ("22:14Z"). Route locals: `domains.ejs` rows get `d.target` (number); `domain.ejs` gets `target` (number).

- [ ] **Step 1: Write the failing tests** `view-helpers.test.js`: `caseLabel(1) === "TARGET 01"`, `caseLabel(12) === "TARGET 12"`; `fileNo("6ae64f190209935fb970e5e9") === "TW-E5E9"`; `zuluNow(new Date("2026-11-01T03:07:59Z")) === "03:07Z"`. In `domain-page.test.js`: create a second domain after the fixture's, GET each page, assert the first shows `TARGET 01` and the second `TARGET 02`; delete the first, assert the second still shows `TARGET 02`.

Note the deletion case: numbering is by `createdAt` among _all domains ever created_ is not stored, so a pure rank would renumber. Store it: add `target: { type: Number }` on `Domain`, assigned at creation as `max(target)+1` for that user (route `POST /domains`), and backfill in the domain page route when missing (rank by `createdAt`). The test above pins this.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the three helpers, the `target` field and its assignment, the backfill, and render "TARGET 01 // TW-E5E9" as a mono label above the domain's `h1` and as a small label in the domains list. The top bar shows `<time class="tw-clock" data-zulu datetime="…">22:14Z</time>` rendered server side; `app.js` updates its text every 60 s aligned to the minute (no animation).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): Zulu clock and stable case labels`.

### Task 5: "New since your last visit" highlight

**Files:**

- Create: `app/src/lib/visit.js`, `app/tests/visit.test.js`
- Modify: `app/src/models/user.js`, `app/src/middleware/session.js`, `app/src/routes/dashboard.js`, `app/src/views/dashboard.ejs`, `app/src/routes/domains.js` (timeline), `app/src/views/domain.ejs`, `app/src/public/css/styles.css`, `app/tests/domains.test.js`

**Interfaces:**

- Produces: `touchVisit(user: {lastSeenAt?: Date, prevVisitAt?: Date}, now: Date) -> null | {lastSeenAt: Date, prevVisitAt?: Date}`; constants `IDLE_MS = 30 * 60_000`, `THROTTLE_MS = 60_000`. User fields `lastSeenAt: Date`, `prevVisitAt: Date`. Events rendered with `data-new` when `e.at > prevVisitAt`.

- [ ] **Step 1: Write the failing tests** `visit.test.js`:

```js
const t0 = new Date("2026-11-01T10:00:00Z");
assert.deepEqual(touchVisit({}, t0), { lastSeenAt: t0 }); // first ever request
assert.equal(touchVisit({ lastSeenAt: new Date(+t0 - 30_000) }, t0), null); // inside the 60 s throttle
assert.deepEqual(touchVisit({ lastSeenAt: new Date(+t0 - 5 * 60_000) }, t0), { lastSeenAt: t0 }); // same visit
const old = new Date(+t0 - 2 * 3600_000);
assert.deepEqual(touchVisit({ lastSeenAt: old }, t0), { lastSeenAt: t0, prevVisitAt: old }); // new visit
```

In `domains.test.js`: with `prevVisitAt` set one hour back, an event at now renders with `data-new` on the dashboard and one two hours back does not.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `readSession` calls `touchVisit(user, new Date())` after loading the user and, when it returns an update, writes it with `User.updateOne` without awaiting the page (errors logged, never thrown); `req.user` keeps the pre-update `prevVisitAt` for this render. Dashboard and timeline rows with `data-new` get a one-time 600 ms fade of a cyan wash (`@keyframes`, `animation-iteration-count: 1`), disabled under `prefers-reduced-motion`. A visually hidden "new" word accompanies the highlight for screen readers.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): highlight events new since the previous visit`.

### Task 6: Page restyle, copy and the agency-words guard

**Files:**

- Modify: every view in `app/src/views/` (dashboard, domains, domain, dark-web, error, placeholder, auth/\*), `app/src/public/css/styles.css`, `app/PRODUCT.md`
- Create: `app/tests/agency-words.test.js`

**Interfaces:**

- Consumes: Tasks 1–5 (fonts, tokens, `.tw-frame`, emblem partial, `caseLabel`/`fileNo`, `data-new`).

- [ ] **Step 1: Write the failing test** `agency-words.test.js`: read every file under `app/src/views/`, `app/src/public/`, and `app/src/lib/view-helpers.js`; assert none matches (case-insensitive, word boundaries) `FBI|CIA|NSA|Bureau|Agency|Federal|Department of|TOP SECRET|CLASSIFIED|SECRET//|NOFORN|seal of`. Also assert `PRODUCT.md` no longer says "dark or light" anywhere and contains "film ops room".
- [ ] **Step 2: Run, expect FAIL** on `PRODUCT.md` (views are clean today; the test guards future edits).
- [ ] **Step 3: Restyle every page with the new system.** Dashboard: h1 "Threat board", the events table as the `.tw-frame` panel. Domain page: case label above the name, sightings panel as `.tw-frame`, tabs and buttons in Chakra Petch. Domains, Leaks (dark-web), error, placeholder and auth pages use the same head, panel and label patterns; sign-in shows the emblem large above the form. Action copy stays plain where a film word would confuse (spec 6.1 "Copy voice"); accessible names unchanged. Update `PRODUCT.md`: personality "film ops room, credible not theatrical", spec 5's two anti-goal lists added to Anti-references, accessibility unchanged.
- [ ] **Step 4: Run the test and the whole suite, expect PASS.**
- [ ] **Step 5: Commit** `feat(app): Ops Center restyle across every page`.

### Task 7: Live check, docs and the whole-branch review

**Files:**

- Modify: `CLAUDE.md` (v2 section: Ops look, fonts vendored, no light theme, the two new guard tests), `app/README.md` (fonts note)

- [ ] **Step 1: Gates.** `npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=high` from the repo root, each aborting the chain on failure. Expected: all green; app test count grows by the new tests.
- [ ] **Step 2: Live check** with the seeded demo (`npm -w app run seed:demo`, app on :3100): dashboard, domains, the acme-corp.com page (all tabs), Leaks, sign-in and an error page, at 1440 px and 375 px. Confirm: no Google request in the network log, every font file 200, no console errors, no horizontal page scroll at 375 px, `prefers-reduced-motion` stops the highlight.
- [ ] **Step 3: Detector** on rendered HTML of the four signed-in pages (the detector skips `.ejs`; save pages as HTML first) and fix real findings.
- [ ] **Step 4: Docs**, then commit `docs: Ops Center look in CLAUDE.md and app README`.
- [ ] **Step 5: Whole-branch review** on the most capable model per the executing skill, fix Critical/Important with a failing test first, ledger the minors.
