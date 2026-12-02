require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
  searchGithub,
  searchGitlab,
  searchNpm,
  probePypi,
  searchNuget,
  MAX_BYTES,
} = require("../src/services/codewatch/sources");
const { createCache, buckets } = require("../src/services/watch/providers");

const json = (body, status = 200) => ({
  ok: status >= 200 && status < 300,
  status,
  text: async () => JSON.stringify(body),
});

/** Fake fetch: first route whose prefix matches answers; every URL is recorded. */
function fakeFetch(routes) {
  const urls = [];
  const fn = async (url, init) => {
    urls.push(String(url));
    assert.match(init.headers["User-Agent"], /ThreatWatcher/);
    assert.ok(init.signal, "every call has a timeout");
    for (const [prefix, res] of routes) if (String(url).startsWith(prefix)) return res(String(url));
    throw new Error(`unexpected ${url}`);
  };
  fn.urls = urls;
  return fn;
}

function countingBuckets() {
  const taken = {};
  const b = {};
  for (const k of ["github", "gitlab", "npm", "pypi", "nuget"])
    b[k] = { take: async () => void (taken[k] = (taken[k] || 0) + 1) };
  return { b, taken };
}

const deps = (fetchImpl, extra = {}) => ({
  fetchImpl,
  cache: createCache({ ttlMs: 60_000 }),
  buckets: countingBuckets().b,
  ...extra,
});

test("providers.js has a bucket for each code source", () => {
  for (const k of ["github", "gitlab", "npm", "pypi", "nuget"])
    assert.equal(typeof buckets[k].take, "function", k);
});

test("GitHub: org and repo searches, links built from the name", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://api.github.com/search/users",
      () =>
        json({
          items: [
            { login: "acme-corp-support", type: "Organization", html_url: "javascript:alert(1)" },
          ],
        }),
    ],
    [
      "https://api.github.com/search/repositories",
      () =>
        json({
          items: [
            {
              full_name: "evil/acme-login",
              owner: { login: "evil" },
              description: "Acme sign in",
              created_at: "2026-11-20T10:00:00Z",
              fork: false,
            },
          ],
        }),
    ],
  ]);
  const { b, taken } = countingBuckets();
  const out = await searchGithub("acme", deps(fetchImpl, { buckets: b }));
  assert.equal(taken.github, 2);
  const u = new URL(fetchImpl.urls[0]);
  assert.equal(u.searchParams.get("q"), "acme in:login type:org");
  assert.equal(u.searchParams.get("per_page"), "50");
  assert.equal(new URL(fetchImpl.urls[1]).searchParams.get("q"), "acme in:name");
  assert.deepEqual(out[0], {
    platform: "github",
    assetType: "org",
    name: "acme-corp-support",
    owner: "acme-corp-support",
    url: "https://github.com/acme-corp-support",
  });
  assert.equal(out[1].assetType, "repo");
  assert.equal(out[1].name, "evil/acme-login");
  assert.equal(out[1].owner, "evil");
  assert.equal(out[1].url, "https://github.com/evil/acme-login");
  assert.equal(out[1].description, "Acme sign in");
  assert.equal(out[1].sourceCreatedAt, "2026-11-20T10:00:00Z");
});

test("a second call for the same query comes from the cache", async () => {
  const fetchImpl = fakeFetch([["https://registry.npmjs.org/", () => json({ objects: [] })]]);
  const d = deps(fetchImpl);
  await searchNpm("acme", d);
  await searchNpm("acme", d);
  assert.equal(fetchImpl.urls.length, 1);
});

test("GitLab: public groups and projects", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://gitlab.com/api/v4/groups",
      () => json([{ full_path: "acme-official", created_at: "2025-01-01T00:00:00Z" }]),
    ],
    [
      "https://gitlab.com/api/v4/projects",
      () =>
        json([
          {
            path_with_namespace: "x/y/acme-sso",
            created_at: "2026-11-01T00:00:00Z",
            description: null,
          },
        ]),
    ],
  ]);
  const out = await searchGitlab("acme", deps(fetchImpl));
  const g = new URL(fetchImpl.urls[0]);
  assert.equal(g.searchParams.get("search"), "acme");
  assert.equal(g.searchParams.get("per_page"), "50");
  assert.equal(new URL(fetchImpl.urls[1]).searchParams.get("simple"), "true");
  assert.deepEqual(
    out.map((c) => [c.assetType, c.name, c.owner, c.url]),
    [
      ["group", "acme-official", "acme-official", "https://gitlab.com/acme-official"],
      ["project", "x/y/acme-sso", "x/y", "https://gitlab.com/x/y/acme-sso"],
    ]
  );
});

test("npm: publisher and maintainers become owners; scoped links keep the @", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://registry.npmjs.org/-/v1/search",
      () =>
        json({
          objects: [
            {
              package: {
                name: "@acme-corp/sdk",
                description: "d",
                publisher: { username: "mallory" },
                maintainers: [{ username: "mallory" }, { username: "eve" }],
              },
            },
          ],
        }),
    ],
  ]);
  const [c] = await searchNpm("acme", deps(fetchImpl));
  const u = new URL(fetchImpl.urls[0]);
  assert.equal(u.searchParams.get("text"), "acme");
  assert.equal(u.searchParams.get("size"), "100");
  assert.equal(c.name, "@acme-corp/sdk");
  assert.equal(c.owner, "mallory");
  assert.deepEqual(c.owners, ["mallory", "eve"]);
  assert.equal(c.url, "https://www.npmjs.com/package/@acme-corp/sdk");
});

test("names with characters outside the registry rules are dropped", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://registry.npmjs.org/",
      () =>
        json({ objects: [{ package: { name: "bad name<script>" } }, { package: { name: "ok" } }] }),
    ],
  ]);
  const out = await searchNpm("acme", deps(fetchImpl));
  assert.deepEqual(
    out.map((c) => c.name),
    ["ok"]
  );
});

test("PyPI: 200 is a project, 404 is absent, other statuses throw", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://pypi.org/pypi/acme-sdk/json",
      () => json({ info: { name: "Acme-SDK", summary: "s", author: "mallory" } }),
    ],
    ["https://pypi.org/pypi/acme-api/json", () => json({ message: "Not Found" }, 404)],
  ]);
  const { b, taken } = countingBuckets();
  const out = await probePypi(["acme-sdk", "acme-api"], deps(fetchImpl, { buckets: b }));
  assert.equal(taken.pypi, 2);
  assert.deepEqual(out, [
    {
      platform: "pypi",
      assetType: "package",
      name: "Acme-SDK",
      owner: "mallory",
      description: "s",
      url: "https://pypi.org/project/Acme-SDK/",
    },
  ]);
  const broken = fakeFetch([["https://pypi.org/", () => json({}, 503)]]);
  await assert.rejects(probePypi(["acme-x"], deps(broken)), /pypi 503/);
});

test("NuGet: search URL from the service index, owners as a list", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://api.nuget.org/v3/index.json",
      () =>
        json({
          resources: [
            { "@id": "https://api.nuget.org/v3/registration5/", "@type": "RegistrationsBaseUrl" },
            { "@id": "https://azuresearch-usnc.nuget.org/query", "@type": "SearchQueryService" },
          ],
        }),
    ],
    [
      "https://azuresearch-usnc.nuget.org/query",
      () =>
        json({
          data: [
            { id: "Acme.Corp.Sdk", owners: "mallory", description: "x", verified: false },
            { id: "Acme.Tools", owners: ["a", "b"] },
          ],
        }),
    ],
  ]);
  const out = await searchNuget("acme", deps(fetchImpl));
  const q = new URL(fetchImpl.urls[1]);
  assert.equal(q.searchParams.get("q"), "acme");
  assert.equal(q.searchParams.get("take"), "100");
  assert.equal(q.searchParams.get("prerelease"), "true");
  assert.equal(q.searchParams.get("semVerLevel"), "2.0.0");
  assert.deepEqual(out[0].owners, ["mallory"]);
  assert.deepEqual(out[1].owners, ["a", "b"]);
  assert.equal(out[0].url, "https://www.nuget.org/packages/Acme.Corp.Sdk");
});

test("NuGet: a search URL outside nuget.org is refused", async () => {
  const fetchImpl = fakeFetch([
    [
      "https://api.nuget.org/v3/index.json",
      () =>
        json({ resources: [{ "@id": "http://evil.example/q", "@type": "SearchQueryService" }] }),
    ],
  ]);
  await assert.rejects(searchNuget("acme", deps(fetchImpl)), /nuget search url/);
});

test("a body over the size cap is refused", async () => {
  const big = { ok: true, status: 200, text: async () => "x".repeat(MAX_BYTES + 1) };
  const fetchImpl = fakeFetch([["https://registry.npmjs.org/", () => big]]);
  await assert.rejects(searchNpm("acme", deps(fetchImpl)), /too large/);
});

test("a 429 throws with the source and status", async () => {
  const fetchImpl = fakeFetch([["https://api.github.com/", () => json({}, 429)]]);
  await assert.rejects(searchGithub("acme", deps(fetchImpl)), /github 429/);
});
