const { request, detail, ProviderError } = require("./http");

/**
 * Cloudflare Zero Trust Gateway list (type DOMAIN) the customer created for us. Checked against
 * developers.cloudflare.com/api (Gateway Lists edit, items list) on 2026-11-29: PATCH with
 * `append`/`remove` changes items; PUT would replace the whole list, so it is never used.
 */
const BASE = "https://api.cloudflare.com/client/v4";
const ACCOUNT = /^[0-9a-f]{32}$/;
const LIST = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** @param {{ accountId?: string, listId?: string, token?: string }} c */
function listUrl(c) {
  if (!ACCOUNT.test(String(c.accountId))) throw new ProviderError("invalid account id");
  if (!LIST.test(String(c.listId))) throw new ProviderError("invalid list id");
  return `${BASE}/accounts/${c.accountId}/gateway/lists/${c.listId}`;
}

const auth = (c) => ({ authorization: `Bearer ${c.token}` });

function check(body) {
  if (!body || body.success !== true) throw new ProviderError(`Cloudflare refused${detail(body)}`);
  return body;
}

/** Every value in the list. */
async function list(c, deps = {}) {
  const url = listUrl(c);
  const values = new Set();
  for (let page = 1; page <= 50; page += 1) {
    const { body } = await request(deps, `${url}/items?page=${page}&per_page=1000`, {
      headers: auth(c),
    });
    check(body);
    for (const item of body.result || []) if (item && item.value) values.add(item.value);
    const pages = (body.result_info && body.result_info.total_pages) || 1;
    if (page >= pages) break;
  }
  return values;
}

/** @param {{ host: string, comment: string }[]} items */
async function add(c, items, deps = {}) {
  if (!items.length) return;
  const append = items.map((i) => ({ value: i.host, description: i.comment }));
  check(
    (await request(deps, listUrl(c), { method: "PATCH", headers: auth(c), json: { append } })).body
  );
}

/** @param {string[]} hosts */
async function remove(c, hosts, deps = {}) {
  if (!hosts.length) return;
  check(
    (
      await request(deps, listUrl(c), {
        method: "PATCH",
        headers: auth(c),
        json: { remove: hosts },
      })
    ).body
  );
}

module.exports = {
  kind: "cloudflare",
  label: "Cloudflare Gateway",
  maxPerTick: 500,
  list,
  add,
  remove,
};
