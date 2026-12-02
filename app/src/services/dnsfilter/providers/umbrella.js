const { request, ProviderError } = require("./http");

/**
 * Cisco Umbrella block destination list the customer created for us. Checked against
 * developer.cisco.com/docs/cloud-security ("Getting Started with Umbrella", Destination Lists
 * overview and the Destination Lists OpenAPI 2.0.0) on 2026-11-29.
 */
const BASE = "https://api.umbrella.com";
const LIST = /^\d{1,12}$/;
const MAX_BATCH = 500;
const tokens = new Map();

function listUrl(c) {
  if (!LIST.test(String(c.listId))) throw new ProviderError("invalid destination list id");
  return `${BASE}/policies/v2/destinationlists/${c.listId}/destinations`;
}

/** OAuth 2.0 client credentials; tokens live one hour, reused until a minute before expiry. */
async function token(c, deps) {
  const now = (deps.now || Date.now)();
  const cached = tokens.get(c.apiKey);
  if (cached && cached.expiresAt - 60_000 > now) return cached.token;
  const basic = Buffer.from(`${c.apiKey}:${c.apiSecret}`).toString("base64");
  const { body } = await request(deps, `${BASE}/auth/v2/token`, {
    method: "POST",
    headers: { authorization: `Basic ${basic}` },
    form: "grant_type=client_credentials",
  });
  if (!body || typeof body.access_token !== "string")
    throw new ProviderError("Umbrella token answer had no access_token");
  const ttl = Number(body.expires_in) > 0 ? Number(body.expires_in) : 3600;
  tokens.set(c.apiKey, { token: body.access_token, expiresAt: now + ttl * 1000 });
  return body.access_token;
}

/** destination -> id (integer) for every destination in the list. */
async function entries(c, deps) {
  const url = listUrl(c);
  const headers = { authorization: `Bearer ${await token(c, deps)}` };
  const map = new Map();
  for (let page = 1; page <= 100; page += 1) {
    const { body } = await request(deps, `${url}?page=${page}&limit=100`, { headers });
    const data = (body && body.data) || [];
    for (const d of data) if (d && d.destination) map.set(d.destination, Number(d.id));
    const total = (body && body.meta && body.meta.total) || 0;
    if (!data.length || map.size >= total || data.length < 100) break;
  }
  return map;
}

async function list(c, deps = {}) {
  return new Set((await entries(c, deps)).keys());
}

/** @param {{ host: string, comment: string }[]} items */
async function add(c, items, deps = {}) {
  if (!items.length) return;
  if (items.length > MAX_BATCH)
    throw new ProviderError(`Umbrella takes at most ${MAX_BATCH} per call`);
  const url = listUrl(c);
  await request(deps, url, {
    method: "POST",
    headers: { authorization: `Bearer ${await token(c, deps)}` },
    json: items.map((i) => ({ destination: i.host, comment: i.comment })),
  });
}

/** Removal is by id, so ids are looked up first; hosts no longer in the list are skipped. */
async function remove(c, hosts, deps = {}) {
  if (!hosts.length) return;
  if (hosts.length > MAX_BATCH)
    throw new ProviderError(`Umbrella takes at most ${MAX_BATCH} per call`);
  const map = await entries(c, deps);
  const ids = hosts.map((h) => map.get(h)).filter((id) => Number.isInteger(id));
  if (!ids.length) return;
  await request(deps, `${listUrl(c)}/remove`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${await token(c, deps)}` },
    json: ids,
  });
}

module.exports = {
  kind: "umbrella",
  label: "Cisco Umbrella",
  maxPerTick: MAX_BATCH,
  list,
  add,
  remove,
  _resetTokens: () => tokens.clear(),
};
