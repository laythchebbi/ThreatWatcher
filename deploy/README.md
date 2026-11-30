# Deploying to the VPS

One host where Coolify's Traefik already holds ports 80 and 443 (Docker network `coolify`,
entrypoints `http` and `https`, certificate resolver `letsencrypt`). Threat Watcher runs as its
own Compose project beside the Coolify apps; Coolify does not manage it.

- `app`: the v2 app (`app/` workspace) with a Python venv holding dnstwist. Port 3000 is only
  reachable through Traefik.
- `mongo`: MongoDB 8.0 on a private network, data in the `threat-watcher_mongo-data` volume.
- Traefik puts HTTP basic auth (`tw-gate`) in front of the whole site, so only people with the
  gate password reach the app's own sign-in. The gate also blocks the public parts (free scan,
  "Is this really us?" page, clone beacon, DNS-filter feeds, MCP endpoint) until it is removed.

## Files on the server (`/opt/threat-watcher/deploy/`, not in git)

`.env`, read by Compose for the labels:

```
TW_HOST=threatwatcher.laythchebbi.com
TW_BASIC_AUTH='<user>:<apr1 hash from: openssl passwd -apr1>'
```

Keep the single quotes: the hash contains `$`.

`app.env`, the app's settings (same names as `app/.env.example`):

```
BASE_URL=https://threatwatcher.laythchebbi.com
SESSION_PASSWORD=<openssl rand -base64 48>
TRUST_PROXY=1
```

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
