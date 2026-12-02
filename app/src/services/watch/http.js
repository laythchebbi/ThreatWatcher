const dnsPromises = require("node:dns/promises");
const tls = require("node:tls");
const crypto = require("node:crypto");
const cheerio = require("cheerio");
const { fetch: undiciFetch, Agent } = require("undici");
const stringSimilarity = require("string-similarity");
const { mapBounded } = require("./dns");

const USER_AGENT = "ThreatWatcher/2 (+https://github.com/threat-watcher)";
const TIMEOUT_MS = 8000;
const MAX_REDIRECTS = 3;
const BODY_CAP = 256 * 1024;

/** Loopback, RFC 1918, link-local, ULA, multicast, unspecified, cloud metadata. */
function isPrivateIp(ip) {
  const v4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  const v6 = ip.toLowerCase();
  if (v6 === "::1" || v6 === "::") return true;
  if (/^f[cd]/.test(v6) || /^fe[89ab]/.test(v6) || /^ff/.test(v6)) return true;
  if (v6.startsWith("::ffff:")) return isPrivateIp(v6.slice(7));
  return false;
}

const isLoopback = (ip) => ip.startsWith("127.") || ip === "::1";

/** Resolve once, vet every address, and hand back the one the fetch must use. */
async function guardHost(host, { resolver, allowPrivate }) {
  const addrs = [];
  for (const fn of ["resolve4", "resolve6"]) {
    try {
      addrs.push(...(await resolver[fn](host)));
    } catch {
      /* one family missing is fine */
    }
  }
  if (!addrs.length) return { error: "unresolved" };
  const blocked = addrs.some((a) => isPrivateIp(a) && !(allowPrivate && isLoopback(a)));
  if (blocked) return { error: "private_target" };
  const address = addrs[0];
  return { address, family: address.includes(":") ? 6 : 4 };
}

/**
 * An undici Agent whose DNS lookup always answers the vetted address, so the
 * connection cannot be rebound between the guard and the request. SNI and
 * Host keep the real hostname.
 */
function makePinnedDispatcher(address, family) {
  // net.connect calls lookup with { all: true } under autoSelectFamily and expects an array.
  const lookup = (_hostname, opts, cb) =>
    opts && opts.all ? cb(null, [{ address, family }]) : cb(null, address, family);
  const agent = new Agent({ connect: { lookup, timeout: TIMEOUT_MS } });
  // exposed for tests
  /** @type {any} */ (agent).lookup = lookup;
  return agent;
}

const { termRegex } = require("./leaks");
const { detectClickfix } = require("./clickfix");
const { extractContacts } = require("../contacts/extract");

const MAX_HREFS = 500;

async function readCapped(res, cap = BODY_CAP) {
  const reader = res.body?.getReader?.();
  if (!reader) return { text: await res.text(), truncated: false };
  const chunks = [];
  let size = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    chunks.push(value);
    if (size >= cap) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
  }
  return { text: Buffer.concat(chunks).subarray(0, cap).toString("utf8"), truncated };
}

function analyse(html, { brandTerms, referenceText }) {
  const clickfix = detectClickfix(html); // before scripts are stripped below
  const $ = cheerio.load(html);
  $("script, style, noscript, template, svg, iframe, [hidden]").remove();
  $(
    '[style*="display:none"], [style*="display: none"], [style*="visibility:hidden"], [style*="visibility: hidden"]'
  ).remove();
  const title = $("title").first().text().trim();
  const visibleText = $("body").text().replace(/\s+/g, " ").trim();
  const linkHosts = $("a[href]")
    .map((_, a) => {
      try {
        return new URL($(a).attr("href"), "http://x/").host;
      } catch {
        return "";
      }
    })
    .get()
    .join(" ");
  const hrefs = $("a[href]")
    .map((_, a) => $(a).attr("href"))
    .get()
    .slice(0, MAX_HREFS);
  const contacts = extractContacts({ text: `${title} ${visibleText}`, hrefs });
  const haystack = `${title} ${visibleText} ${linkHosts}`;
  const brandTermFound = brandTerms.some((t) => termRegex(t).test(haystack));
  const hasPasswordForm = $('input[type="password"]').length > 0;
  const similarity = referenceText
    ? Number(stringSimilarity.compareTwoStrings(visibleText, referenceText).toFixed(4))
    : null;
  return { title, visibleText, brandTermFound, hasPasswordForm, similarity, clickfix, contacts };
}

/**
 * Fetch one lookalike's page with the SSRF guard (spec 7.4 step 4).
 * @returns {Promise<object>} PageFacts
 */
async function fetchPage(name, opts) {
  const {
    fetchImpl = undiciFetch,
    resolver = dnsPromises,
    brandTerms = [],
    referenceText,
    allowPrivate = false,
    port,
    insecure = false,
    path = "/",
    now = () => new Date(),
  } = opts;
  const facts = {
    status: null,
    title: "",
    finalHost: name,
    redirects: [],
    headers: {},
    hasPasswordForm: false,
    brandTermFound: false,
    visibleText: "",
    similarity: null,
    truncated: false,
    contacts: [],
    fetchedAt: now(),
  };
  const schemes = insecure ? ["http"] : ["https", "http"];
  for (const scheme of schemes) {
    let url = `${scheme}://${name}${port ? `:${port}` : ""}${path}`;
    facts.redirects = [];
    try {
      for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        const parsed = new URL(url);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          facts.error = "bad_scheme";
          return facts;
        }
        const host = parsed.hostname;
        const vetted = await guardHost(host, { resolver, allowPrivate });
        if (vetted.error) {
          facts.error = vetted.error;
          return facts;
        }
        const res = await fetchImpl(url, {
          redirect: "manual",
          headers: { "User-Agent": USER_AGENT, Accept: "text/html,*/*;q=0.5" },
          signal: AbortSignal.timeout(TIMEOUT_MS),
          dispatcher: makePinnedDispatcher(vetted.address, vetted.family),
          pinnedIp: vetted.address,
        });
        const location = res.headers.get("location");
        if (res.status >= 300 && res.status < 400 && location) {
          url = new URL(location, url).toString();
          facts.redirects.push(new URL(url).hostname);
          continue;
        }
        facts.status = res.status;
        facts.finalHost = host;
        facts.headers = {
          server: res.headers.get("server") || undefined,
          "content-type": res.headers.get("content-type") || undefined,
          "set-cookie": res.headers.getSetCookie?.() || undefined,
        };
        const { text, truncated } = await readCapped(res);
        facts.truncated = truncated;
        Object.assign(facts, analyse(text, { brandTerms, referenceText }));
        delete facts.error;
        return facts;
      }
      facts.error = "too_many_redirects";
      return facts;
    } catch (err) {
      facts.error = err.code || err.name || String(err.message);
    }
  }
  return facts;
}

/** Leaf-certificate fingerprints for a host (https only). */
function fetchCertificate(host, { connect = tls.connect } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    try {
      const sock = connect(
        { host, port: 443, servername: host, rejectUnauthorized: false, timeout: TIMEOUT_MS },
        () => {
          try {
            const cert = sock.getPeerCertificate(true);
            const spki = cert.pubkey
              ? crypto.createHash("sha256").update(cert.pubkey).digest("hex")
              : null;
            const issuer = [cert.issuer?.O, cert.issuer?.CN].filter(Boolean).join(" ");
            done({
              fingerprint256: cert.fingerprint256 || null,
              spki,
              issuer,
              notBefore: cert.valid_from ? new Date(cert.valid_from) : null,
            });
          } finally {
            sock.end();
          }
        }
      );
      sock.setTimeout?.(TIMEOUT_MS, () => {
        sock.end();
        done(null);
      });
      sock.on("error", () => done(null));
    } catch {
      done(null);
    }
  });
}

/**
 * Pages for resolving sightings, highest similarity first, at most `limit`,
 * `concurrency` in flight.
 * @param {{ concurrency?: number, limit?: number }} [opts]
 * @returns {Promise<Map<string, object>>}
 */
async function fetchPages(sightings, deps, opts = {}) {
  const { concurrency = 8, limit } = opts;
  const ordered = [...sightings].sort((a, b) => (b.similarity || 0) - (a.similarity || 0));
  const picked = limit ? ordered.slice(0, limit) : ordered;
  const results = await mapBounded(picked, concurrency, async (s) => [
    s.lookalike,
    await fetchPage(s.lookalike, deps),
  ]);
  return new Map(results);
}

/**
 * One HTTPS GET with the same SSRF guard and pinned dispatcher as fetchPage,
 * for JSON APIs: no redirects (a 3xx comes back as is), capped body.
 * @param {string} url
 * @param {{ fetchImpl?: Function, resolver?: object, allowPrivate?: boolean, accept?: string, timeoutMs?: number, bodyCap?: number, userAgent?: string }} [opts]
 * @returns {Promise<{ status: number | null, text: string, error?: string }>}
 */
async function fetchGuarded(url, opts = {}) {
  const {
    fetchImpl = undiciFetch,
    resolver = dnsPromises,
    allowPrivate = false,
    accept = "application/json",
    timeoutMs = TIMEOUT_MS,
    bodyCap = BODY_CAP,
    userAgent = USER_AGENT,
  } = opts;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { status: null, text: "", error: "bad_url" };
  }
  if (parsed.protocol !== "https:") return { status: null, text: "", error: "bad_scheme" };
  const vetted = await guardHost(parsed.hostname, { resolver, allowPrivate });
  if (vetted.error) return { status: null, text: "", error: vetted.error };
  try {
    const res = await fetchImpl(parsed.toString(), {
      redirect: "manual",
      headers: { "User-Agent": userAgent, Accept: accept },
      signal: AbortSignal.timeout(timeoutMs),
      dispatcher: makePinnedDispatcher(vetted.address, vetted.family),
      pinnedIp: vetted.address,
    });
    const { text } = await readCapped(res, bodyCap);
    return { status: res.status, text };
  } catch (err) {
    return { status: null, text: "", error: err.code || err.name || String(err.message) };
  }
}

module.exports = {
  fetchGuarded,
  fetchPage,
  fetchPages,
  fetchCertificate,
  isPrivateIp,
  termRegex,
  makePinnedDispatcher,
  guardHost,
  readCapped,
  USER_AGENT,
};
