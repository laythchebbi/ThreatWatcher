const { request, detail, ProviderError } = require("./http");
const { normaliseHost } = require("../guards");

/**
 * NextDNS profile denylist. Checked against nextdns.github.io/api on 2026-11-29 (the API is
 * marked beta). Entries cover the domain and all its subdomains. Some user errors come back
 * with HTTP 200 and an `errors` array, so the body is always checked.
 */
const BASE = "https://api.nextdns.io";
const PROFILE = /^[a-z0-9]{1,32}$/i;

function base(c) {
  if (!PROFILE.test(String(c.profile))) throw new ProviderError("invalid profile id");
  return `${BASE}/profiles/${c.profile}/denylist`;
}

const auth = (c) => ({ "x-api-key": String(c.apiKey) });

function check(body) {
  if (body && Array.isArray(body.errors) && body.errors.length)
    throw new ProviderError(`NextDNS refused${detail(body)}`);
  return body;
}

async function list(c, deps = {}) {
  const url = base(c);
  const values = new Set();
  let cursor = null;
  for (let i = 0; i < 50; i += 1) {
    const q = cursor ? `?cursor=${encodeURIComponent(cursor)}` : "";
    const { body } = await request(deps, url + q, { headers: auth(c) });
    check(body);
    for (const d of (body && body.data) || []) if (d && d.id) values.add(d.id);
    cursor = body && body.meta && body.meta.pagination && body.meta.pagination.cursor;
    if (!cursor) break;
  }
  return values;
}

/** One POST per host; maxPerTick keeps a tick to 50 calls. */
async function add(c, items, deps = {}) {
  const url = base(c);
  for (const i of items) {
    const { body } = await request(deps, url, {
      method: "POST",
      headers: auth(c),
      json: { id: i.host, active: true },
    });
    check(body);
  }
}

async function remove(c, hosts, deps = {}) {
  const url = base(c);
  for (const h of hosts) {
    if (normaliseHost(h) !== h) throw new ProviderError("invalid host");
    const { status, body } = await request(deps, `${url}/${h}`, {
      method: "DELETE",
      headers: auth(c),
      allow: [404],
    });
    if (status !== 404) check(body);
  }
}

module.exports = { kind: "nextdns", label: "NextDNS", maxPerTick: 50, list, add, remove };
