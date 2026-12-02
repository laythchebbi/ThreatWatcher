# Deploying to the VPS

One host where Coolify's Traefik already holds ports 80 and 443 (Docker network `coolify`,
entrypoints `http` and `https`, certificate resolver `letsencrypt`). Threat Watcher runs as its
own Compose project beside the Coolify apps; Coolify does not manage it.

- `app`: the v2 app (`app/` workspace) with a Python venv holding dnstwist. Port 3000 is only
  reachable through Traefik.
- `tor`: a client-only Tor proxy (Debian's `tor` package) that the app's onion reader uses. See
  "Tor and dark web sources" below.
- `mongo`: MongoDB 8.0 on a private network, data in the `threat-watcher_mongo-data` volume.
- The app's own sign-in is the front door. `SIGNUP_ALLOWED` in `app.env` limits who can create
  an account. (Until 2026-11-30 a Traefik basic-auth gate sat in front; it was removed when the
  allowlist shipped.)

## Files on the server (`/opt/threat-watcher/deploy/`, not in git)

`.env`, read by Compose for the labels:

```
TW_HOST=threatwatcher.laythchebbi.com
```

`app.env`, the app's settings (same names as `app/.env.example`):

```
BASE_URL=https://threatwatcher.laythchebbi.com
SESSION_PASSWORD=<openssl rand -base64 48>
TRUST_PROXY=1
ADMIN_EMAILS=owner@example.com
TOR_SOCKS_URL=socks5://tor:9050
```

`ADMIN_EMAILS` lists the accounts that can open `/admin/sources`. Compose already sets
`TOR_SOCKS_URL` for the app, so it only needs to be in `app.env` to point somewhere else.

`SIGNUP_ALLOWED` limits sign-up to listed emails and `@domains`. To create an account without
email, run `sudo docker compose exec app node scripts/create-account.js <email>`: it prints a
one-time link (one hour) where the owner sets the password.

`TRUST_PROXY=1` trusts one hop (Traefik), so rate limits see the client IP. Add `SMTP_URL`,
`MAIL_FROM` and API keys there when needed; without `SMTP_URL` mail is logged, not sent.

## Deploy or update

From the repository, on the branch to deploy:

```bash
git archive --format=tar.gz -o /tmp/tw.tar.gz HEAD
scp /tmp/tw.tar.gz ubuntu@54.36.102.76:/tmp/
ssh ubuntu@54.36.102.76 'sudo tar -xzf /tmp/tw.tar.gz -C /opt/threat-watcher && cd /opt/threat-watcher/deploy && sudo docker compose up -d --build'
```

The archive never contains `deploy/.env` or `deploy/app.env` (they are not tracked), so an
update keeps them. Logs: `sudo docker compose -f /opt/threat-watcher/deploy/docker-compose.yml logs -f app`.

## Tor and dark web sources

The `tor` service is a client-only Tor proxy built from `deploy/tor/Dockerfile` (Debian's `tor`
package, running as `debian-tor`). It listens on SOCKS port 9050 on the `internal` network only.
It publishes no port, is not on the `coolify` network, and `torrc` accepts connections only from
private Docker address ranges. It is not a relay or an exit. The app reaches it through
`TOR_SOCKS_URL` (`socks5://tor:9050`) to read `.onion` pages.

Check it with `sudo docker compose logs tor` (look for `Bootstrapped 100%`) and with
`sudo docker compose ps`, where the healthcheck shows `healthy` once the SOCKS port answers.
Healthy means the port is open, not that the Tor circuit works; the logs show that.

Onion and other sources are added on `/admin/sources` by an account listed in `ADMIN_EMAILS`.
Nothing is seeded from files any more; the old Python crawler and its systemd timer are gone.

Safety rules for sources: read public pages only. Never sign in, never post, and never download
files. The reader follows these rules and sources that need them should not be added.

The ransomware victim feed comes from RansomLook (ransomlook.io), licensed under CC BY 4.0.
