const crypto = require("node:crypto");
const logger = require("../../logger");
const { Domain, Sighting, Event, AiWatchRun, AiWatchState } = require("../../models");
const { scoreDomains, isPunycode, isSubstringMatch } = require("../similarity");
const { compare } = require("../watch/severity");
const { mapBounded } = require("../watch/dns");
const { extractHosts, extractPhones } = require("./extract");
const {
  isOwned,
  isCommon,
  loadCommonHosts,
  checkRegistration,
  registrableName,
} = require("./classify");
const { createBudget } = require("./budget");
const { questionsFor, isLoginQuestion } = require("./questions");
const { recordUnregistered, markRegistered } = require("../advisor/intake");

const MAX_HOSTS_CHECKED = 40; // RDAP and DNS lookups per run stay bounded
const SOURCE = "ai-answer";

let commonHosts;

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");

/**
 * One AI-assistant watch run for one protected domain (spec 2026-11-29-ai-watch-design.md):
 * ask, extract, classify, then sightings, advisor rows, events and the run record.
 * @param {any} domain a Domain document or lean object
 * @param {{ providers: import("./providers/anthropic").Provider[], capUsd: number, now?: Date,
 *   resolver?: any, fetchImpl?: typeof fetch, buckets?: any, common?: Set<string> }} deps
 */
async function runAiWatch(domain, deps) {
  const { providers, capUsd, now = new Date(), resolver, fetchImpl, buckets } = deps;
  const common = deps.common || (commonHosts ||= loadCommonHosts());
  const budget = createBudget(capUsd);
  const questions = questionsFor(domain);
  const ownNames = (
    await Domain.find({ userId: domain.userId, kind: { $ne: "supplier" } }, { name: 1 }).lean()
  ).map((d) => d.name);
  if (!ownNames.includes(domain.name)) ownNames.push(domain.name);

  // 1. Ask: question by question, every provider in turn, until the cap or the questions run out.
  const answers = [];
  const summary = new Map(
    providers.map((p) => [
      p.id,
      {
        id: p.id,
        model: p.model,
        calls: 0,
        inputTokens: 0,
        outputTokens: 0,
        costUsd: 0,
        error: "",
      },
    ])
  );
  const dead = new Set();
  outer: for (const question of questions) {
    for (const p of providers) {
      if (dead.has(p.id)) continue;
      if (!budget.reserve(p, question)) break outer;
      const s = summary.get(p.id);
      const row = { provider: p.id, model: p.model, question, hosts: [], phones: [] };
      s.calls += 1;
      try {
        const out = await p.ask(question);
        const usd = budget.charge(p, out);
        s.inputTokens += out.inputTokens;
        s.outputTokens += out.outputTokens;
        s.costUsd += usd;
        Object.assign(row, {
          stop: out.stop,
          inputTokens: out.inputTokens,
          outputTokens: out.outputTokens,
          costUsd: usd,
          answerSha256: sha256(out.text),
          answerChars: out.text.length,
          hosts: extractHosts(out.text),
          phones: extractPhones(out.text),
        });
      } catch (err) {
        row.error = String(err.message || err).slice(0, 200);
        if (err.fatal) {
          dead.add(p.id);
          s.error = row.error;
        }
      }
      answers.push(row);
    }
  }

  // 2. Merge what was extracted.
  const hosts = new Map();
  const phones = new Map();
  for (const a of answers) {
    for (const h of a.hosts) {
      const e = hosts.get(h) || hosts.set(h, { providers: new Set(), questions: new Set() }).get(h);
      e.providers.add(a.provider);
      e.questions.add(a.question);
    }
    for (const ph of a.phones) {
      (phones.get(ph) || phones.set(ph, new Set()).get(ph)).add(a.provider);
    }
  }

  // 3. Classify.
  const verdicts = new Map();
  const toCheck = [];
  for (const host of hosts.keys()) {
    if (isOwned(host, ownNames)) verdicts.set(host, "owned");
    else if (isCommon(host, common)) verdicts.set(host, "common");
    else if (toCheck.length < MAX_HOSTS_CHECKED) toCheck.push(host);
    else verdicts.set(host, "unknown");
  }
  const regByName = new Map();
  await mapBounded([...new Set(toCheck.map(registrableName))], 4, async (name) => {
    regByName.set(name, await checkRegistration(name, { resolver, fetchImpl, buckets }));
  });
  for (const host of toCheck) {
    const reg = regByName.get(registrableName(host));
    verdicts.set(host, reg === "registered" ? "sighting" : reg);
  }

  // 4. Sightings, advisor rows, events.
  const events = [];
  let sightings = 0;
  const unregistered = new Map();
  for (const [host, facts] of hosts) {
    const verdict = verdicts.get(host);
    const meta = { providers: [...facts.providers], questions: [...facts.questions] };
    if (verdict === "unregistered") {
      const name = registrableName(host);
      const e = unregistered.get(name) || unregistered.set(name, { hosts: [], ...meta }).get(name);
      e.hosts.push(host);
      continue;
    }
    if (verdict !== "sighting") continue;
    await markRegistered({ domainId: domain._id, name: registrableName(host), now });
    sightings += 1;
    const event = await upsertSighting(domain, host, meta, now);
    if (event) events.push(event);
  }
  for (const [name, detail] of unregistered) {
    await recordUnregistered({
      userId: domain.userId,
      domainId: domain._id,
      name,
      source: SOURCE,
      detail: { ...detail, lastRunAt: now },
      now,
    });
  }

  // 5. Phone numbers: new and not the customer's own raises an event, except on the first run.
  const [state, earlier] = await Promise.all([
    AiWatchState.findOne({ domainId: domain._id }, { knownPhones: 1 }).lean(),
    AiWatchRun.find({ domainId: domain._id }, { "phones.phone": 1 }).lean(),
  ]);
  const known = new Set(state?.knownPhones || []);
  const seenBefore = new Set(earlier.flatMap((r) => (r.phones || []).map((p) => p.phone)));
  const firstRun = earlier.length === 0;
  const phoneRows = [...phones].map(([phone, provs]) => ({
    phone,
    known: known.has(phone),
    newNumber: !seenBefore.has(phone),
    providers: [...provs],
  }));
  for (const p of phoneRows) {
    if (firstRun || p.known || !p.newNumber) continue;
    events.push({
      userId: domain.userId,
      domainId: domain._id,
      kind: "ai_answer_phone",
      severity: "medium",
      at: now,
      payload: { phone: p.phone, providers: p.providers },
    });
  }
  if (events.length) await Event.insertMany(events);

  const run = await AiWatchRun.create({
    userId: domain.userId,
    domainId: domain._id,
    startedAt: now,
    finishedAt: new Date(),
    capUsd,
    costUsd: budget.spent,
    capped: budget.capped,
    providers: [...summary.values()],
    answers,
    hosts: [...hosts].map(([host, f]) => ({
      host,
      verdict: verdicts.get(host),
      providers: [...f.providers],
      questions: [...f.questions],
    })),
    phones: phoneRows,
  });
  logger.info(
    {
      domain: domain.name,
      calls: answers.length,
      hosts: hosts.size,
      sightings,
      unregistered: unregistered.size,
      costUsd: Number(budget.spent.toFixed(6)),
      capped: budget.capped,
    },
    "ai watch run done"
  );
  return { runId: run._id, sightings, unregistered: unregistered.size, events: events.length };
}

/**
 * Create or flag the sighting for `host`. Returns the event to raise, or null when the sighting
 * already carried AI facts, or is ignored, or stays dismissed.
 */
async function upsertSighting(domain, host, meta, now) {
  const severity = meta.questions.some(isLoginQuestion) ? "high" : "medium";
  const prev = await Sighting.findOne({ domainId: domain._id, lookalike: host }).lean();
  const addFacts = {
    "aiWatch.lastSeenAt": now,
  };
  const addSets = {
    "aiWatch.providers": { $each: meta.providers },
    "aiWatch.questions": { $each: meta.questions },
  };
  let sightingId;
  let raise = false;
  if (!prev) {
    const similarity = scoreDomains(domain.name, [host], 0)[0]?.similarity ?? 0;
    const created = await Sighting.create({
      userId: domain.userId,
      domainId: domain._id,
      lookalike: host,
      firstSeenAt: now,
      lastSeenAt: now,
      similarity,
      punycode: isPunycode(host),
      substring: isSubstringMatch(domain.name, host),
      severity,
      state: "open",
      aiWatch: { firstSeenAt: now, lastSeenAt: now, ...meta },
    });
    sightingId = created._id;
    raise = true;
  } else {
    sightingId = prev._id;
    /** @type {Record<string, any>} */
    const $set = { ...addFacts };
    if (!prev.aiWatch?.firstSeenAt) {
      $set["aiWatch.firstSeenAt"] = now;
      raise = prev.state !== "ignored";
      if (prev.state === "dismissed") {
        raise = compare(severity, prev.dismissedAtSeverity || "low") > 0;
        if (raise) $set.state = "open";
      }
      if (raise && compare(severity, prev.severity || "low") > 0) $set.severity = severity;
    }
    await Sighting.updateOne({ _id: prev._id }, { $set, $addToSet: addSets });
  }
  if (!raise) return null;
  return {
    userId: domain.userId,
    domainId: domain._id,
    sightingId,
    kind: "ai_answer_host",
    severity,
    at: now,
    payload: { lookalike: host, providers: meta.providers, questions: meta.questions },
  };
}

module.exports = { runAiWatch, SOURCE };
