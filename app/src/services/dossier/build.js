const { mapEvidence } = require("./elements");
const { forumsFor } = require("./forum");
const { POLICIES, CHECKED_ON, CCTLD_DB_URL } = require("./policies");
const { strings, fill, money } = require("./i18n");
const { caseLabel, fileNo } = require("../../lib/view-helpers");

/** Scores like "0.92" become "0,92" in French. */
function localVars(lang, vars = {}) {
  if (lang !== "fr") return vars;
  const out = { ...vars };
  for (const k of ["score"]) if (out[k] != null) out[k] = String(out[k]).replace(".", ",");
  return out;
}

/**
 * One localized dossier: every string already in the reader's language, so the page
 * and the PDF print the same words. `lang` is "en" or "fr" (Quebec French).
 */
function buildDossier({
  domain,
  sighting,
  events = [],
  mentions = [],
  lang = "en",
  now = new Date(),
}) {
  const T = strings(lang);
  const ev = mapEvidence({ domain, sighting, events, mentions });
  const forum = forumsFor(sighting.lookalike);
  const f = ev.facts;
  const none = T.labels.none;

  const factRows = [
    { label: T.facts.lookalike, value: f.lookalike, mono: true },
    ...(f.unicode ? [{ label: T.facts.unicode, value: f.unicode, mono: true }] : []),
    { label: T.facts.own, value: f.own, mono: true },
    { label: T.facts.registrar, value: f.registrar || T.labels.unknown },
    { label: T.facts.registeredAt, value: f.registeredAt || T.labels.unknown, mono: true },
    { label: T.facts.firstSeenAt, value: f.firstSeenAt || T.labels.unknown, mono: true },
    { label: T.facts.a, value: f.a.join(", ") || none, mono: true },
    { label: T.facts.mx, value: f.mx.join(", ") || none, mono: true },
    { label: T.facts.ns, value: f.ns.join(", ") || none, mono: true },
    {
      label: T.facts.cert,
      value: f.certFirstIssued ? `${f.certIssuer || T.labels.unknown}, ${f.certFirstIssued}` : none,
    },
    {
      label: T.facts.page,
      value: f.pageStatus
        ? `HTTP ${f.pageStatus}${f.pageTitle ? `, "${f.pageTitle.slice(0, 80)}"` : ""}`
        : none,
    },
    { label: T.facts.severity, value: T.severity[f.severity] || f.severity || T.labels.unknown },
  ];

  const options = forum.options.map(({ policy }) => {
    const p = POLICIES[policy];
    const P = T.policies[policy];
    return {
      id: policy,
      name: P.name,
      url: p.url,
      policyLine: fill(
        p.version
          ? T.labels.policyLineVersion
          : p.dated
            ? T.labels.policyLine
            : T.labels.policyLineUndated,
        { version: p.version, date: p.dated, checked: CHECKED_ON }
      ),
      notes: Object.keys(p.refs).length ? P.notes : [...P.notes, T.labels.otherTests],
      providers: p.providers.map((pr) => {
        const name = T.providers[pr.id] || pr.id;
        const rest = pr.note ? `: ${T.providerNotes[pr.note]}` : "";
        const fees = (pr.fees || []).map((fee) =>
          fill(fee.effective ? T.labels.feeEffective : T.labels.fee, {
            what: T.fees[fee.what],
            amount: money(lang, fee.amount, fee.currency),
            date: fee.asOf,
            effective: fee.effective,
          })
        );
        return { name, url: pr.url, rest, line: `${name}${rest} (${pr.url})`, fees };
      }),
    };
  });

  const tldShown = `.${forum.tld}`;
  const summary = fill(T.forumSummary[forum.kind], { tld: tldShown });
  const registryNote = forum.checkRegistry
    ? fill(T.labels.registryNote, { tld: tldShown, url: CCTLD_DB_URL })
    : null;

  const refs = (id) =>
    forum.options
      .filter(({ policy }) => POLICIES[policy].refs[id])
      .map(({ policy }) => `${T.policies[policy].short} ${POLICIES[policy].refs[id]}`)
      .join(" / ") || T.labels.refsUnknown;
  // CDRP alone: its own wording (bad faith at registration only, "some evidence").
  const titles = forum.kind === "cctld_ca" ? T.elementsCdrp : T.elements;

  const elements = ev.elements.map((el) => ({
    id: el.id,
    title: titles[el.id],
    refs: refs(el.id),
    evidence: el.evidence.map((e) => ({
      code: e.code,
      text: fill(T.evidence[e.code], localVars(lang, e.vars)),
      strengthId: e.strength,
      strength: T.strength[e.strength],
      at: e.at || null,
    })),
    gaps: el.gaps.map((g) => fill(T.gaps[g.code], g.vars || {})),
  }));

  const sources = [
    ...forum.options.map(({ policy }) => ({
      label: T.policies[policy].name,
      url: POLICIES[policy].url,
      checked: fill(T.labels.checked, { date: CHECKED_ON }),
    })),
    ...forum.options.map(({ policy }) => ({
      label: `${T.labels.providersList}: ${T.policies[policy].short}`,
      url: POLICIES[policy].providersUrl,
      checked: fill(T.labels.checked, { date: CHECKED_ON }),
    })),
    ...forum.options.flatMap(({ policy }) =>
      POLICIES[policy].providers.flatMap((pr) =>
        (pr.fees || []).length
          ? [
              {
                label: fill(T.labels.feeSource, { provider: T.providers[pr.id] || pr.id }),
                url: pr.fees[0].source,
                checked: fill(T.labels.checked, { date: pr.fees[0].asOf }),
              },
            ]
          : []
      )
    ),
    ...(forum.checkRegistry
      ? [
          {
            label: T.labels.cctldDb,
            url: CCTLD_DB_URL,
            checked: fill(T.labels.checked, { date: CHECKED_ON }),
          },
        ]
      : []),
  ];
  // One line per URL.
  const seen = new Set();
  const uniqueSources = sources.filter((s) => (seen.has(s.url) ? false : seen.add(s.url)));

  const preparedDate = now.toISOString().slice(0, 16).replace("T", " ");
  return {
    lang,
    title: T.title,
    titleFor: fill(T.labels.titleFor, { title: T.title, name: f.lookalike }),
    noticeShort: T.noticeShort,
    noticeRest: T.noticeRest,
    notice: `${T.noticeShort}. ${T.noticeRest}`,
    prepared: fill(T.labels.prepared, { date: preparedDate }),
    caseRef: `${domain.target ? caseLabel(domain.target) + " // " : ""}${fileNo(sighting._id)}`,
    labels: T.labels,
    facts: { lookalike: f.lookalike, unicode: f.unicode },
    factRows,
    warnings: ev.warnings.map((w) => T.warnings[w]),
    forum: { kind: forum.kind, tld: forum.tld, summary, options, registryNote },
    elements,
    nextSteps: T.nextSteps,
    log: ev.log.map((e) => ({
      at: new Date(e.at).toISOString().slice(0, 16).replace("T", " "),
      label: T.events[e.kind] || e.kind,
      severity: T.severity[e.severity] || e.severity,
      severityId: e.severity,
    })),
    sources: uniqueSources,
    policyNames: forum.options.map(({ policy }) => T.policies[policy].short),
    pageOf: (n, total) => fill(T.labels.pageOf, { n, total }),
  };
}

module.exports = { buildDossier };
