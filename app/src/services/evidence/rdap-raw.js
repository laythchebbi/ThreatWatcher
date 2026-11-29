const { buckets: defaultBuckets } = require("../watch/providers");
const { readCapped } = require("./tsa");

const MAX_BYTES = 1024 * 1024;

/**
 * The registry's RDAP answer as received (rdap.lookupRdap keeps three fields; evidence keeps
 * all of it, with the URL rdap.org redirected to).
 * @param {string} name
 * @param {{ fetchImpl?: typeof fetch, buckets?: any, now?: () => Date }} [opts]
 */
async function fetchRdapRaw(
  name,
  { fetchImpl = fetch, buckets = defaultBuckets, now = () => new Date() } = {}
) {
  const requestUrl = `https://rdap.org/domain/${encodeURIComponent(name)}`;
  const out = {
    requestUrl,
    finalUrl: null,
    status: null,
    contentType: null,
    fetchedAt: now().toISOString(),
    body: null,
    error: null,
  };
  try {
    await buckets.rdap.take();
    const res = await fetchImpl(requestUrl, {
      redirect: "follow",
      headers: {
        Accept: "application/rdap+json, application/json",
        "User-Agent": "ThreatWatcher/2",
      },
      signal: AbortSignal.timeout(10_000),
    });
    out.finalUrl = res.url || requestUrl;
    out.status = res.status;
    out.contentType = res.headers.get("content-type");
    const buf = await readCapped(res, MAX_BYTES);
    if (!buf) return { ...out, error: "too_large" };
    const text = buf.toString("utf8");
    if (!res.ok) return { ...out, error: `http_${res.status}` };
    try {
      out.body = JSON.parse(text);
    } catch {
      return { ...out, error: "not_json", text: text.slice(0, 4096) };
    }
    return out;
  } catch (err) {
    return { ...out, error: err.code || err.name || "error" };
  }
}

module.exports = { fetchRdapRaw };
