# Threat Watcher v2 (app/ workspace) for a single VPS. Build context: the repository root.
FROM node:22-bookworm-slim

# Python worker: dnstwist permutations. The URL classifier stays off (no model file shipped),
# so scikit-learn and numpy from app/ml/requirements.txt are not installed.
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir dnstwist==20250130 dnspython==2.6.1

WORKDIR /srv
# npm workspaces need every workspace manifest to install from the root lockfile.
COPY package.json package-lock.json ./
COPY app/package.json app/package.json
COPY backend/package.json backend/package.json
COPY frontend/package.json frontend/package.json
RUN npm ci --omit=dev --workspace app --include-workspace-root=false --ignore-scripts \
  && npm cache clean --force

COPY app app
RUN rm -rf app/tests app/.env && chown -R node:node /srv/app

ENV NODE_ENV=production PORT=3000 PYTHON_BIN=/opt/venv/bin/python
USER node
WORKDIR /srv/app
EXPOSE 3000
CMD ["node", "src/server.js"]
