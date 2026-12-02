// Shared fixtures for the ticketing connector tests. No database, no network.
const ONION = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";

const domain = { _id: "665f00000000000000000001", name: "acme.com" };
const user = { _id: "665f000000000000000000aa", email: "c@example.com" };
const baseUrl = "https://tw.example.net";

const sightingA = {
  _id: "665f0000000000000000000a",
  lookalike: "acme-login.com",
  dns: { resolves: true, a: ["203.0.113.7"], mx: ["mx.acme-login.com"], ns: [] },
  rdap: { registrar: "Example Registrar, Inc.", registeredAt: new Date("2026-11-27T09:00:00Z") },
  cert: { issuer: "R11" },
  http: { status: 200, title: "Acme sign in", hasPasswordForm: true },
};

const sightingB = {
  _id: "665f0000000000000000000b",
  lookalike: "acrne.com",
  dns: { resolves: true, a: ["198.51.100.4"], mx: [], ns: [] },
  rdap: {},
  cert: {},
  http: {},
};

function ev(id, sighting, kind, severity, at, payload = {}) {
  return {
    _id: id,
    domainId: domain._id,
    sightingId: sighting ? sighting._id : undefined,
    kind,
    severity,
    at: new Date(at),
    payload: { lookalike: sighting ? sighting.lookalike : undefined, ...payload },
    sighting,
  };
}

const events = [
  ev("e1", sightingA, "new_lookalike", "medium", "2026-11-29T10:00:00Z"),
  ev("e2", sightingA, "page_mimics_login", "critical", "2026-11-29T10:05:00Z", {
    note: `mirror at http://${ONION}/login`,
  }),
  ev("e3", sightingB, "dns_live", "high", "2026-11-29T10:01:00Z"),
];

/** A recording stub for Plan 2's safePost. `replies` are consumed in order. */
function stubPost(replies) {
  const calls = [];
  const queue = [...replies];
  async function post(url, body, opts = {}) {
    calls.push({ url, body, opts });
    const next = queue.shift();
    if (!next) throw new Error(`unexpected call ${opts.method || "POST"} ${url}`);
    return typeof next === "function" ? next(url, body, opts) : next;
  }
  post.calls = calls;
  return post;
}

module.exports = { ONION, domain, user, baseUrl, sightingA, sightingB, ev, events, stubPost };
