# Deploying to the VPS

One host where Coolify's Traefik already holds ports 80 and 443 (Docker network `coolify`,
entrypoints `http` and `https`, certificate resolver `letsencrypt`). Threat Watcher runs as its
own Compose project beside the Coolify apps; Coolify does not manage it.

- `app`: the v2 app (`app/` workspace) with a Python venv holding dnstwist. Port 3000 is only
  reachable through Traefik.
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
```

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
