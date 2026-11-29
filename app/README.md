# Threat Watcher v2 — `app/`

The single-process successor to `backend/` + `frontend/`. One Express server
renders the pages and runs the watch; sign-in is built in; MongoDB is the only
service. Design: `docs/superpowers/specs/2026-10-30-threat-watcher-v2-design.md`.
Plans 1 and 2 of 3 are in (`docs/superpowers/plans/2026-10-31-v2-core.md`,
`2026-10-31-v2-signals.md`): accounts, domains, the watch cycle with
permutations, DNS, certificates, page facts, RDAP, email posture and leak
mentions (crawled pages and Have I Been Pwned). Alerts, the UI pass and
deleting the old apps are Plan 3.

## Run locally

```bash
# MongoDB (pick one)
docker run -d --name tw-mongo -p 27017:27017 mongo:7
brew install mongodb-community && brew services start mongodb-community

# Python worker: dnstwist permutations (+ the optional URL classifier)
python3 -m venv app/.venv && app/.venv/bin/pip install -r app/ml/requirements.txt

# App
cp app/.env.example app/.env        # set SESSION_PASSWORD; PYTHON_BIN=app/.venv/bin/python
npm install                         # from the repo root, installs every workspace
npm -w app start                    # → http://localhost:3000
```

Another project on this Mac tends to hold port 3000; run with `PORT=3100` and
`BASE_URL=http://localhost:3100` when it does.

Until Plan 3 adds the SMTP transport, verification and reset emails are
logged instead of sent (full text at `info` outside production); copy the
link out of the log. Behind nginx set `TRUST_PROXY=loopback` so the per-IP
rate limits see real client addresses. Add a domain, press **Scan now** or wait for the
minute tick, and the first watch cycle (the baseline) fills the domain page.

## "Is this really us?" page

Settings → Check page sets the owned domains and numbers and the scam-number list, and gives the
public link `/check/<slug>` (English, `?lang=fr` for French). Reports land in `phish_reports`.
Design: `docs/superpowers/specs/2026-11-29-is-this-us-design.md`.

## MCP endpoint (read only)

`POST /mcp` is a Model Context Protocol server over streamable HTTP (MCP TypeScript SDK v2,
stateless; 2025-era and 2026-07-28 clients). Create a token under **Settings → API tokens**
and give the client `Authorization: Bearer <token>`:

```json
{
  "mcpServers": {
    "threat-watcher": {
      "type": "http",
      "url": "http://localhost:3000/mcp",
      "headers": { "Authorization": "Bearer tw_..." }
    }
  }
}
```

Tools: `list_domains`, `list_open_threats`, `get_sighting`, `posture_summary`,
`list_leak_mentions`. They return structured fields only, never page HTML, titles or leak text
(prompt-injection boundary in `docs/superpowers/specs/2026-11-29-mcp-server-design.md`).
Tokens are stored as sha256, carry the `read` scope, and stop working after a password or
email change.

## Fonts and look

The interface uses fonts served by the app itself from `src/public/fonts/`
(no font CDN; `src/public/fonts/README.md` says how to refresh them). There is one
dark theme. `tests/contrast.test.js` fails if a colour token in
`src/public/css/styles.css` drops below WCAG AA contrast.

## Test data

```bash
npm -w app run seed:demo   # local only; refuses NODE_ENV=production
```

Creates a verified test account with two watched domains (acme-corp.com,
northwind-bank.com), lookalikes in every tab, events, leak mentions and a
crawled leak page. The sign-in details are at the top of `scripts/seed-demo.js`.
Running it again replaces that account's data and signs it out. Next real scan
is five hours out; press **Scan now** to run one against live sources.

## MSP console

`/msp` (spec `docs/superpowers/specs/2026-11-29-msp-console-design.md`). A verified person
creates an MSP and adds clients; each client is an account nobody signs in to, so every page
and the watch cycle work per client unchanged. **Open** a client to work inside it;
the console (or **Back to console**) leaves it. Roles: owner, admin, analyst, viewer, each
optionally limited to some clients. Invites are links the owner copies and sends; no email
goes out. The billing CSV gives domains now and the month's peak per client, no prices.
PSA ticket builders for ConnectWise, Autotask and HaloPSA are in `src/services/psa/`;
sending them is phase 2 (it needs the `safePost` from `account-connectors`).

## Tests

```bash
npm -w app test      # node --test; route and model tests use mongodb-memory-server
```

The first run downloads a MongoDB binary (about 150 MB) into
`~/.cache/mongodb-binaries`. Pure modules (diff, severity, permute, dns,
password, session) need no database.

## Layout

```
src/server.js         boot: db → worker → scheduler → listen
src/app.js            createApp(): middleware, routes, error handling (tests listen on port 0)
src/config.js         zod-validated .env
src/middleware/       session (iron-session + sessionVersion), rate-limit, origin-check, errors
src/services/auth.js  signup, login, verify, reset
src/services/password.js  scrypt
src/services/watch/   permute → certs → dns → rdap → http → posture → diff → leaks → cycle → scheduler
                      providers (token buckets, label cache), severity, warninglists, hibp
src/services/evidence/  evidence packages: WARC capture, DNS/RDAP/cert records, RFC 3161, custody log, zip
src/services/ml-bridge.js  the Python worker (permute + classify)
src/services/aiwatch/  weekly AI-assistant brand watch: providers (Anthropic SDK, OpenAI Responses),
                      host and phone extraction, cost cap, scheduler; page at /ai-watch
src/services/advisor/intake.js  unregistered names for the registration advisor (AdvisorCandidate)
src/routes/           auth, dashboard, domains (+ sighting/mention actions, terms, HIBP key, scan now), darkweb
src/mcp/              MCP endpoint: router (bearer auth), tools, shape (what may leave)
src/views/            EJS, Console look; styles in public/css/styles.css
ml/url_classifier.py  worker; ml/requirements.txt
data/warninglists/    vendored MISP lists (npm run update:warninglists)
data/darkweb-sources.json  crawl targets (npm run seed:sources)
scripts/darkweb_crawl.py   Tor crawler (hourly timer), scripts/seed-sources.js
src/services/people/  executive name watch: consent, name matching, its own scheduler and 180-day purge
                      (Settings, People; spec docs/superpowers/specs/2026-11-29-exec-name-watch-design.md)
```
