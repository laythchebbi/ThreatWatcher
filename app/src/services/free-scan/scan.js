const dnsPromises = require("node:dns/promises");
const { domainToASCII } = require("node:url");
// Page fetches attach an undici 8 pool; Node 22's built-in fetch rejects it, so default to undici's.
const { fetch: undiciFetch } = require("undici");
const logger = require("../../logger");
const FreeScan = require("../../models/freeScan");
const { scoreDomains } = require("../similarity");
const { combosquats, splitDomain } = require("../watch/permute");
const { resolveCandidates, probeWildcardTlds, tldOf, mapBounded } = require("../watch/dns");
const { fetchPage, fetchPages } = require("../watch/http");
const { checkPosture } = require("../watch/posture");
const { isReservedTld } = require("./domain");
const { LIMITS } = require("./limits");

const HOSTNAME =
  /^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const CLONE_SIMILARITY = 0.5;

/** Worker permutations plus combosquats, cleaned, public TLDs only, best `max` by similarity. */
async function candidatesFor(name, worker, max) {
  let list = [];
  try {
    list = await worker.permute(name);
  } catch (err) {
    // No dnstwister.report fallback here: the public page must not relay traffic to a third party.
    logger.warn(
      { err: { message: err.message }, domain: name },
      "free scan: worker permute failed"
    );
  }
  const clean = new Set();
  for (const raw of [...(Array.isArray(list) ? list : []), ...combosquats(name)]) {
    const n = domainToASCII(
      String(raw || "")
        .trim()
        .toLowerCase()
    );
    if (n && n !== name && HOSTNAME.test(n) && !isReservedTld(n)) clean.add(n);
  }
  return scoreDomains(name, [...clean], 0)
    .slice(0, max)
    .map((s) => s.domain);
}

/** An SPF record that authorises some sender ("v=spf1 -all" says the name sends no mail). */
async function sendsMail(resolver, name) {
  let records = [];
  try {
    records = (await resolver.resolveTxt(name)).map((parts) => parts.join(""));
  } catch {
    return false;
  }
  const spf = records.find((r) => /^v=spf1\b/i.test(r));
  if (!spf) return false;
  return spf
    .split(/\s+/)
    .slice(1)
    .some((t) => t && !/^[-~?]all$/i.test(t) && !/^exp=/i.test(t));
}

const ok2xx = (status) => typeof status === "number" && status >= 200 && status < 300;

/**
 * One public scan: permutations → DNS → mail records → pages → posture. Counts and the
 * per-name facts that stay hidden until the visitor verifies the domain.
 * @param {string} name a name already through normalise() and assertPublic()
 * @param {{ worker: { permute: (d: string) => Promise<string[]> }, resolver?: any, fetchImpl?: any, random?: any, limits?: typeof LIMITS }} deps
 */
async function runFreeScan(name, deps) {
  const { worker, resolver = dnsPromises, fetchImpl = undiciFetch, random, limits = LIMITS } = deps;
  const { label } = splitDomain(name);
  const brandTerms = [...new Set([label, label.replace(/-/g, " ")])];

  const candidates = await candidatesFor(name, worker, limits.maxCandidates);
  const wild = await probeWildcardTlds([...new Set(candidates.map(tldOf))], {
    resolver,
    ...(random ? { random } : {}),
  });
  const kept = candidates.filter((c) => !wild.has(tldOf(c)));
  const observed = await resolveCandidates(kept, { resolver, concurrency: limits.dnsConcurrency });
  const names = [...observed.keys()];

  const spf = new Map();
  await mapBounded(names, limits.dnsConcurrency, async (n) => {
    spf.set(n, await sendsMail(resolver, n));
  });

  const own = await fetchPage(name, { fetchImpl, resolver, brandTerms: [] }).catch(() => null);
  const referenceText = own?.visibleText || "";
  const similarity = new Map(scoreDomains(name, names, 0).map((s) => [s.domain, s.similarity]));
  const pages = await fetchPages(
    names.map((lookalike) => ({ lookalike, similarity: similarity.get(lookalike) || 0 })),
    { fetchImpl, resolver, brandTerms, referenceText },
    { concurrency: limits.pageConcurrency, limit: limits.maxPages }
  );

  const details = names.map((n) => {
    const dns = observed.get(n);
    const page = pages.get(n);
    const live = ok2xx(page?.status);
    const mimics = Boolean(page?.hasPasswordForm && page?.brandTermFound);
    const looksSame = typeof page?.similarity === "number" && page.similarity >= CLONE_SIMILARITY;
    const mailReady = dns.mx.length > 0 || spf.get(n) === true;
    return {
      name: n,
      a: dns.a,
      mx: dns.mx,
      spf: spf.get(n) === true,
      live,
      clone: live && (mimics || looksSame),
      mailReady,
      status: page?.status ?? undefined,
      title: (page?.title || "").slice(0, 200),
    };
  });
  details.sort(
    (x, y) =>
      Number(y.clone) - Number(x.clone) ||
      (similarity.get(y.name) || 0) - (similarity.get(x.name) || 0)
  );

  const posture = await checkPosture(name, { resolver }).catch(() => null);
  return {
    counts: {
      candidates: candidates.length,
      lookalikes: details.length,
      liveClones: details.filter((d) => d.clone).length,
      mailReady: details.filter((d) => d.mailReady).length,
    },
    posture: posture
      ? {
          grade: posture.grade,
          findings: posture.findings,
          spf: posture.spf,
          dmarc: posture.dmarc,
          dkim: posture.dkim,
        }
      : null,
    details,
  };
}

/**
 * Run a queued scan and store the result. Never throws; a failure or the deadline marks the
 * row failed with a short cache life so the visitor can retry soon.
 * @param {string} name
 * @param {Parameters<typeof runFreeScan>[1] & { now?: () => Date, deadlineMs?: number }} deps
 */
async function executeScan(name, deps) {
  const now = deps.now || (() => new Date());
  const deadlineMs = deps.deadlineMs ?? LIMITS.deadlineMs;
  await FreeScan.updateOne({ domain: name }, { $set: { status: "running", startedAt: now() } });
  let timer;
  try {
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(
        () => reject(Object.assign(new Error("timeout"), { code: "timeout" })),
        deadlineMs
      );
    });
    const out = await Promise.race([runFreeScan(name, deps), deadline]);
    const at = now();
    await FreeScan.updateOne(
      { domain: name },
      {
        $set: {
          status: "done",
          counts: out.counts,
          posture: out.posture,
          details: out.details,
          finishedAt: at,
          expiresAt: new Date(at.getTime() + LIMITS.cacheMs),
        },
        $unset: { error: 1 },
      }
    );
    logger.info({ domain: name, ...out.counts }, "free scan done");
  } catch (err) {
    const at = now();
    await FreeScan.updateOne(
      { domain: name },
      {
        $set: {
          status: "failed",
          error: err.code === "timeout" ? "timeout" : "scan_error",
          finishedAt: at,
          expiresAt: new Date(at.getTime() + LIMITS.failedCacheMs),
        },
      }
    ).catch(() => {});
    logger.warn({ err: { message: err.message }, domain: name }, "free scan failed");
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { runFreeScan, executeScan, sendsMail };
