/**
 * Documented search APIs of code hosts and package registries (spec:
 * 2026-11-29-code-package-watch-design). Every call takes a token from its bucket in
 * providers.js and is cached per query in the shared label cache. Links are built from the
 * name, never copied from a response.
 */
const { buckets: defaultBuckets, labelCache } = require("../watch/providers");

const MAX_BYTES = 5 * 1024 * 1024;
const TIMEOUT_MS = 15_000;
const UA = "ThreatWatcher/2 (code and package watch)";
const PER_PAGE = 50;
const NUGET_INDEX = "https://api.nuget.org/v3/index.json";
// Registry and code-host names: letters, digits, . _ - and / for paths, @ for npm scopes.
const SAFE_NAME = /^@?[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

/** @typedef {{ platform: string, assetType: string, name: string, owner?: string, owners?: string[], description?: string, sourceCreatedAt?: string, url: string }} Candidate */

const seg = (path) =>
  String(path)
    .split("/")
    .map((s) => encodeURIComponent(s).replace(/^%40/, "@"))
    .join("/");

const LINKS = {
  github: (name) => `https://github.com/${seg(name)}`,
  gitlab: (name) => `https://gitlab.com/${seg(name)}`,
  npm: (name) => `https://www.npmjs.com/package/${seg(name)}`,
  pypi: (name) => `https://pypi.org/project/${seg(name)}/`,
  nuget: (name) => `https://www.nuget.org/packages/${seg(name)}`,
};

/** Drop empty fields and names that break the registry rules; add the link. @returns {Candidate|null} */
function candidate(fields) {
  if (!fields.name || fields.name.length > 214 || !SAFE_NAME.test(fields.name)) return null;
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v) && !v.length) continue;
    out[k] = typeof v === "string" ? v.slice(0, k === "description" ? 300 : 214) : v;
  }
  out.url = LINKS[fields.platform](fields.name);
  return /** @type {Candidate} */ (out);
}

/**
 * GET JSON through the source's bucket, with a timeout and a size cap.
 * @returns {Promise<any>} parsed body, or null on 404 when `allow404`
 */
async function getJson(source, url, { fetchImpl, buckets, allow404 = false }) {
  await buckets[source].take();
  const res = await fetchImpl(url, {
    headers: { "User-Agent": UA, Accept: "application/json" },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (allow404 && res.status === 404) return null;
  if (!res.ok) throw new Error(`${source} ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_BYTES) throw new Error(`${source} body too large`);
  return JSON.parse(text);
}

/** Run `fn` once per key within the cache TTL. */
async function cached(cache, key, fn) {
  const hit = cache.get(key);
  if (hit !== undefined) return hit;
  const value = await fn();
  cache.set(key, value);
  return value;
}

const withDefaults = (d = {}) => ({
  fetchImpl: d.fetchImpl || fetch,
  buckets: d.buckets || defaultBuckets,
  cache: d.cache || labelCache,
});

const list = (v) => (Array.isArray(v) ? v : v ? [v] : []).map(String).filter(Boolean);
const compactList = (arr) => /** @type {Candidate[]} */ (arr.filter(Boolean));

/** GitHub organisations whose login contains the query, and repositories whose name does. */
async function searchGithub(query, d) {
  const opts = withDefaults(d);
  return cached(opts.cache, `code:github:${query}`, async () => {
    const q = (s) => new URLSearchParams({ q: s, per_page: String(PER_PAGE) });
    const orgs = await getJson(
      "github",
      `https://api.github.com/search/users?${q(`${query} in:login type:org`)}`,
      opts
    );
    const repos = await getJson(
      "github",
      `https://api.github.com/search/repositories?${q(`${query} in:name`)}`,
      opts
    );
    return compactList([
      ...(orgs?.items || []).map((o) =>
        candidate({ platform: "github", assetType: "org", name: o.login, owner: o.login })
      ),
      ...(repos?.items || [])
        .filter((r) => !r.fork)
        .map((r) =>
          candidate({
            platform: "github",
            assetType: "repo",
            name: r.full_name,
            owner: r.owner?.login,
            description: r.description,
            sourceCreatedAt: r.created_at,
          })
        ),
    ]);
  });
}

/** Public GitLab groups and projects matching the query (no token: public results only). */
async function searchGitlab(query, d) {
  const opts = withDefaults(d);
  return cached(opts.cache, `code:gitlab:${query}`, async () => {
    const q = new URLSearchParams({ search: query, per_page: String(PER_PAGE) });
    const groups = await getJson("gitlab", `https://gitlab.com/api/v4/groups?${q}`, opts);
    const projects = await getJson(
      "gitlab",
      `https://gitlab.com/api/v4/projects?${q}&simple=true`,
      opts
    );
    return compactList([
      ...(Array.isArray(groups) ? groups : []).map((g) =>
        candidate({
          platform: "gitlab",
          assetType: "group",
          name: g.full_path,
          owner: g.full_path,
          description: g.description,
          sourceCreatedAt: g.created_at,
        })
      ),
      ...(Array.isArray(projects) ? projects : []).map((p) =>
        candidate({
          platform: "gitlab",
          assetType: "project",
          name: p.path_with_namespace,
          owner: String(p.path_with_namespace || "")
            .split("/")
            .slice(0, -1)
            .join("/"),
          description: p.description,
          sourceCreatedAt: p.created_at,
        })
      ),
    ]);
  });
}

/** npm packages matching the query (`/-/v1/search`, size up to 250; we take 100). */
async function searchNpm(query, d) {
  const opts = withDefaults(d);
  return cached(opts.cache, `code:npm:${query}`, async () => {
    const q = new URLSearchParams({ text: query, size: "100" });
    const body = await getJson("npm", `https://registry.npmjs.org/-/v1/search?${q}`, opts);
    return compactList(
      (body?.objects || []).map((/** @type {any} */ o) => {
        const p = o?.package || {};
        return candidate({
          platform: "npm",
          assetType: "package",
          name: p.name,
          owner: p.publisher?.username,
          owners: list((p.maintainers || []).map((m) => m?.username)),
          description: p.description,
        });
      })
    );
  });
}

/** PyPI has no search API: look each generated name up in the JSON API (404 = absent). */
async function probePypi(names, d) {
  const opts = withDefaults(d);
  const out = [];
  for (const name of names) {
    const found = await cached(opts.cache, `code:pypi:${name}`, async () => {
      const body = await getJson("pypi", `https://pypi.org/pypi/${seg(name)}/json`, {
        ...opts,
        allow404: true,
      });
      if (!body?.info) return null;
      const i = body.info;
      return candidate({
        platform: "pypi",
        assetType: "package",
        name: i.name || name,
        owner: i.author || i.maintainer,
        description: i.summary,
      });
    });
    if (found) out.push(found);
  }
  return out;
}

/** The SearchQueryService URL from the NuGet service index, cached; only nuget.org hosts. */
async function nugetSearchUrl(opts) {
  return cached(opts.cache, "code:nuget:index", async () => {
    const index = await getJson("nuget", NUGET_INDEX, opts);
    const res = (index?.resources || []).find((r) =>
      String(r["@type"] || "").startsWith("SearchQueryService")
    );
    let url;
    try {
      url = new URL(String(res?.["@id"]));
    } catch {
      url = null;
    }
    if (!url || url.protocol !== "https:" || !/(^|\.)nuget\.org$/.test(url.hostname))
      throw new Error("nuget search url not on nuget.org");
    return url.href;
  });
}

/** NuGet packages matching the query (V3 search, take 100, prerelease and SemVer 2 included). */
async function searchNuget(query, d) {
  const opts = withDefaults(d);
  return cached(opts.cache, `code:nuget:${query}`, async () => {
    const base = await nugetSearchUrl(opts);
    const q = new URLSearchParams({
      q: query,
      take: "100",
      prerelease: "true",
      semVerLevel: "2.0.0",
    });
    const body = await getJson("nuget", `${base}?${q}`, opts);
    return compactList(
      (body?.data || []).map((p) => {
        const owners = list(p.owners);
        return candidate({
          platform: "nuget",
          assetType: "package",
          name: p.id,
          owner: owners[0],
          owners,
          description: p.description || p.summary,
        });
      })
    );
  });
}

/** Search sources by platform; PyPI is probed separately with generated names. */
const SEARCHES = { github: searchGithub, gitlab: searchGitlab, npm: searchNpm, nuget: searchNuget };

module.exports = {
  searchGithub,
  searchGitlab,
  searchNpm,
  probePypi,
  searchNuget,
  SEARCHES,
  MAX_BYTES,
  LINKS,
};
