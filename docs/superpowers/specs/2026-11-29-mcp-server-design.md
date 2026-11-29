# MCP server (feature #30) — design

Date: 2026-11-29. Row 30 of `2026-11-29-feature-research.md`. Branch `claude/f30-mcp-server-6e710a`,
cut from `features-base`.

## Goal

Let a user ask an AI assistant (Claude Desktop, an IDE agent, any MCP client) about their own
watch: which lookalikes are open, the facts about one of them, and the email posture of their
domains. The server is read-only. It answers with structured fields, never with page HTML,
page titles or leak text.

## SDK and transport (checked 2026-11-29)

- The current official TypeScript SDK is v2, split into packages. `npm view` on 2026-11-29:
  `@modelcontextprotocol/server` 2.4.0, `@modelcontextprotocol/node` 2.1.2,
  `@modelcontextprotocol/client` 2.4.0 (tests only). The v1 `@modelcontextprotocol/sdk` 1.32.2
  is the old line; the v2 README calls v2 "the stable release line" and says it implements the
  2026-07-28 MCP spec.
- Docs read: `ts.sdk.modelcontextprotocol.io/v2/serving/http`, `/servers/tools`,
  `/serving/express`, `/serving/authorization`, `/migration/upgrade-to-v2`.
- Wiring: `createMcpHandler(factory)` from the server package, wrapped by `toNodeHandler()`
  from the node package, mounted with `router.all("/", ...)` in our Express 4 app. The factory
  runs once per HTTP request, so each request gets a fresh `McpServer` bound to one user. This is
  Streamable HTTP, stateless. The default `legacy: "stateless"` also serves 2025-era clients,
  which most clients still are. Tests cover both: the official client by default negotiates
  `2025-11-25`, and pinned with `versionNegotiation` it speaks `2026-07-28`. GET and DELETE answer 405.
- The packages ship a CommonJS build, so plain `require()` works. They use zod 4 and dedupe onto
  the app's zod 4.6.7.
- `@modelcontextprotocol/express` is not used. It adds `cors` and mostly builds a separate app.
  We need our own bearer check and already have an Origin check.

## Tokens

- New collection `api_tokens` (`models/apiToken.js`): `userId`, `name` (1 to 60 chars),
  `tokenHash` (sha256 hex, unique), `prefix` (first 10 chars, shown in the list), `scope`
  (enum `["read"]`, default `read`), `sessionVersion`, `expiresAt` (null = no expiry),
  `lastUsedAt`, timestamps.
- Token format `tw_` + 32 random bytes in base64url. Shown once, right after creation, on the
  rendered page (never in a redirect URL). Only the hash is stored. sha256 is enough because
  the token has 256 bits of entropy; scrypt is for passwords.
- Revoke deletes the row. At most 10 tokens per user. Expiry choices 30, 90 (default), 365 days
  or none.
- A token records the user's `sessionVersion` at creation and stops working when it changes.
  Password change, password reset and email change already bump it, so a stolen password
  cannot leave a working token behind, and no shared auth code changes. The list marks such a
  token "void" and offers only revoke.
- Account deletion removes the tokens (`ApiToken` added to `ownedModels()`).

## Endpoint auth (`/mcp`)

- `Authorization: Bearer tw_...` only. Session cookies are ignored: `/mcp` is mounted before
  `readSession`, and the route never reads `req.user`.
- Missing header: 401 with `WWW-Authenticate: Bearer realm="threat-watcher"`. Unknown, expired,
  void or deleted-user token: 401 with `error="invalid_token"`. A scope other than `read`: 403
  `insufficient_scope`. All three answer JSON-RPC-shaped errors so clients show a reason.
- Origin check: a request that sends an `Origin` must match `BASE_URL` (the MCP spec asks servers
  to validate Origin against DNS rebinding). Requests without one pass, as for other non-browser
  clients.
- Rate limits: 60 failed attempts per IP per 15 min, 120 requests per token per minute.
- `lastUsedAt` is written at most once a minute per token.

## Tools

Every tool is registered with `annotations: { readOnlyHint: true }`, a zod `outputSchema`, and
returns `structuredContent` plus the same JSON as one text block. Every query filters on the
token owner's `userId`; an id that belongs to someone else is "not found", the same as an id
that does not exist.

| Tool                 | Input                                         | Returns                                                                                      |
| -------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `list_domains`       | none                                          | watched domains: name, case number, last and next watch, posture grade, open lookalikes      |
| `list_open_threats`  | `domain?`, `minSeverity?`, `limit` (1 to 100) | open lookalikes, most severe first: id, lookalike, severity, dates, DNS, page and cert facts |
| `get_sighting`       | `id`                                          | one lookalike in full (DNS, RDAP, cert, page facts, model score) and its last 20 events      |
| `posture_summary`    | `domain?`                                     | per domain: grade, SPF, DMARC, DKIM selectors found, our own finding sentences               |
| `list_leak_mentions` | `domain?`, `limit` (1 to 100)                 | open leak mentions: source, which of the user's terms matched, severity, dates; no excerpt   |

## Prompt-injection boundary

The tool output goes straight into a language model's context. Anything an attacker controls is
a way to give that model instructions ("ignore previous instructions and..."). So the server
never returns:

- page HTML, page titles, response headers or redirect URLs (`http.title`, `http.headers`,
  `http.redirects`);
- leak text (`Mention.excerpt`), leak source URLs (`Mention.sourceRef`) or crawled pages;
- event payloads (they can carry titles or excerpts);
- raw certificate TBS data.

What it does return:

- Booleans, numbers, dates, enums and our own fixed sentences (posture findings).
- Domain and host names (the lookalike, MX, NS, final host), which the attacker chooses. They
  are passed through `safeHost()`: lower case, letters, digits, hyphens and dots only, at most
  253 chars; anything else is dropped. That leaves a hostname like
  `ignore-previous-instructions.com`, which cannot be avoided when the product reports domains.
- IP addresses, only if `net.isIP()` accepts them.
- Registrar names and certificate issuers. These come from registries and CAs, not from the
  attacker's page. They are clipped to 120 chars with control characters removed.

Tool descriptions also tell the client that the fields are data about suspicious domains and are
not instructions. That is advice to the model, not a control.

## What it cannot do

- It cannot dismiss, ignore or rescan anything. Write tools would need a separate scope and a
  confirmation design; they are out of scope.
- `readOnlyHint` is a hint to the client; the read-only guarantee is that no write tool is
  registered and every handler only reads.
- No OAuth. Clients that only support OAuth discovery cannot connect; Claude Desktop, Claude
  Code and most IDE clients accept a static `Authorization` header.

## UI

Settings gets an "API tokens" tab (`/settings/api-tokens`): the endpoint URL with a copy-ready
client config, the create form (name, expiry), the one-time token panel, and the token list with
prefix, scope, created, last used, expires, status and a revoke button.

## Calls made here (not asked of the owner)

- sessionVersion binding instead of explicit revocation hooks in password and email code.
- Five tools; `list_leak_mentions` added beside the three named in the row, metadata only.
- Revoke deletes; no audit history of revoked tokens.

## Shared files touched

`app/src/app.js` (two mounts), `app/src/models/index.js` (one line),
`app/src/services/account.js` (`ownedModels`), `app/src/views/settings/_nav.ejs` (one tab),
`app/types/express.d.ts` (`req.auth`, `req.apiToken`), `app/package.json`, `backend/package.json`
(mongoose pin), `package-lock.json`.
