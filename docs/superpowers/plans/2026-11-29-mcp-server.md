# MCP server — plan

Spec: `docs/superpowers/specs/2026-11-29-mcp-server-design.md`. TDD: each task writes its tests
first, watches them fail, then builds. Gates after every task: `npm run lint`,
`npm run typecheck`, `npm test`, `npm audit --audit-level=high`.

## Task 0 — dependencies (done in dd2694c)

`@modelcontextprotocol/server` 2.4.0 and `/node` 2.1.2 (exact), `/client` 2.4.0 as a dev
dependency. mongoose 8.24.11 in app and backend for the high advisory on the base.

## Task 1 — token model and service

- Test `tests/api-tokens.test.js`: create returns `tw_` token once and stores only its sha256;
  `verify` accepts it and returns the user; rejects unknown, expired, void (sessionVersion
  bumped), deleted-user tokens; 10-token cap; revoke only by owner; `lastUsedAt` throttled.
- Build `src/models/apiToken.js`, `src/services/api-tokens.js`; register in `models/index.js`
  and `account.ownedModels()`.

## Task 2 — settings page

- Test `tests/settings-api-tokens.test.js`: page needs sign-in; create shows the token once and
  the list shows only the prefix; bad name 400; revoke removes it; user B cannot revoke A's
  token (404, row kept); account deletion removes tokens.
- Build `src/routes/api-tokens.js`, `src/views/settings/api-tokens.ejs`, the tab in `_nav.ejs`,
  mount before `/settings` in `app.js`.

## Task 3 — output shaping

- Test `tests/mcp-shape.test.js`: `safeHost`, `safeIp`, `clipText`; sighting shape has no
  title, headers, redirects, excerpt, sourceRef or payload even when the rows hold injection text.
- Build `src/mcp/shape.js`.

## Task 4 — endpoint and tools

- Test `tests/mcp.test.js` with the official client over HTTP against the real app: no header,
  wrong scheme, unknown, expired, void, wrong-scope tokens fail with 401/403; a session cookie
  alone fails; foreign Origin 403; tools list is the five read-only tools; each tool returns
  structured content; user A never sees user B's domains, sightings or mentions, and
  `get_sighting` on B's id answers not found; GET 405.
- Build `src/middleware/bearer-auth.js`, `src/mcp/tools.js`, `src/mcp/router.js`; mount `/mcp`
  before `readSession` in `app.js`; type `req.auth` in `types/express.d.ts`.

## Task 5 — docs and gates

`app/README.md` section on connecting a client; run all four gates; commit with explicit paths.
