/**
 * One CSV's headers and rows per framework, in English or French. Values stay typed (Date,
 * number, string); csv.js turns them into text. Design:
 * docs/superpowers/specs/2026-11-29-compliance-evidence-design.md
 */

const { LEAK_SOURCES, leakSourceLabel } = require("../../lib/leak-sources");
const { redactOnion } = require("../darkweb/refs");
const { FRAMEWORKS, REGISTER_ITEMS } = require("./frameworks");
const { nis2Deadlines, addYearsUtc } = require("./timeline");

/** @typedef {"en" | "fr"} Lang */

const L = {
  severity: {
    en: { low: "low", medium: "medium", high: "high", critical: "critical" },
    fr: { low: "faible", medium: "moyenne", high: "élevée", critical: "critique" },
  },
  state: {
    en: { open: "open", dismissed: "dismissed", ignored: "ignored", recorded: "recorded" },
    fr: { open: "ouvert", dismissed: "rejeté", ignored: "ignoré", recorded: "enregistré" },
  },
  yes: { en: "yes", fr: "oui" },
  no: { en: "no", fr: "non" },
  record: {
    en: {
      lookalike: "lookalike detection",
      posture: "email posture",
      event: "event",
      mention: "leak mention",
    },
    fr: {
      lookalike: "détection de sosie",
      posture: "posture courriel",
      event: "événement",
      mention: "mention dans une fuite",
    },
  },
  kind: {
    en: {
      new_lookalike: "Lookalike registered",
      dns_live: "Now resolves in DNS",
      mx_live: "Can receive mail (MX)",
      infra_changed: "Infrastructure changed",
      gone: "Stopped resolving",
      cert_issued: "TLS certificate issued",
      page_live: "Web page went live",
      page_mimics_login: "Login page copy is live",
      posture_weak: "Your email posture is weak",
      leak_mention: "Mentioned in a leak",
    },
    fr: {
      new_lookalike: "Sosie enregistré",
      dns_live: "Résout maintenant dans le DNS",
      mx_live: "Peut recevoir du courriel (MX)",
      infra_changed: "Infrastructure modifiée",
      gone: "Ne résout plus",
      cert_issued: "Certificat TLS émis",
      page_live: "Page web en ligne",
      page_mimics_login: "Copie de la page de connexion en ligne",
      posture_weak: "Votre posture courriel est faible",
      leak_mention: "Mentionné dans une fuite",
    },
  },
  // Where the information behind each event kind was collected.
  collectedFrom: {
    en: {
      new_lookalike: "Domain permutations, certificate logs and DNS",
      dns: "DNS",
      cert_issued: "Certificate Transparency logs",
      page: "Web page fetch",
      posture_weak: "Your SPF, DKIM and DMARC records",
      ...Object.fromEntries(LEAK_SOURCES.map((s) => [s, leakSourceLabel(s, "en")])),
      darkweb: "Dark web crawl",
    },
    fr: {
      new_lookalike: "Permutations de domaine, journaux de certificats et DNS",
      dns: "DNS",
      cert_issued: "Journaux Certificate Transparency",
      page: "Récupération de la page web",
      posture_weak: "Vos enregistrements SPF, DKIM et DMARC",
      ...Object.fromEntries(LEAK_SOURCES.map((s) => [s, leakSourceLabel(s, "fr")])),
      darkweb: "Exploration du Web clandestin",
    },
  },
};

const sev = (s, lang) => L.severity[lang][s] || s || "";
const stateOf = (s, lang) => L.state[lang][s] || s || "";
const yesNo = (b, lang) => (b ? L.yes[lang] : L.no[lang]);
const kindLabel = (k, lang) => L.kind[lang][k] || k;

function sourceKey(e) {
  if (e.kind === "leak_mention") return e.payload?.source || "darkweb";
  if (["dns_live", "mx_live", "infra_changed", "gone"].includes(e.kind)) return "dns";
  if (["page_live", "page_mimics_login"].includes(e.kind)) return "page";
  return e.kind;
}
const collectedFrom = (e, lang) => L.collectedFrom[lang][sourceKey(e)] || "";

/** The protected domain itself for posture events, else the lookalike or the leak source. */
const subjectOf = (e, domainName) =>
  e.payload?.lookalike ||
  redactOnion(e.payload?.sourceRef) ||
  (e.kind === "posture_weak" ? domainName : "");

const SUPPORTS = {
  en: (f) => `Supports evidence for ${f.en.short}`,
  fr: (f) => `Appuie la preuve à l’égard de ${f.fr.short}`,
};

const HEADERS = {
  pci: {
    en: [
      "Reference",
      "Statement",
      "Record type",
      "Protected domain",
      "Lookalike",
      "Baseline",
      "First seen (UTC)",
      "Last seen (UTC)",
      "Severity",
      "State",
      "Resolves in DNS",
      "Mail servers (MX)",
      "Certificate first issued (UTC)",
      "Password form",
      "Page similarity",
      "SPF policy",
      "DMARC policy",
      "DKIM selectors found",
      "Posture grade",
      "Posture checked (UTC)",
    ],
    fr: [
      "Référence",
      "Énoncé",
      "Type d’enregistrement",
      "Domaine protégé",
      "Sosie",
      "Base initiale",
      "Vu la première fois (UTC)",
      "Vu la dernière fois (UTC)",
      "Gravité",
      "État",
      "Résout dans le DNS",
      "Serveurs de courriel (MX)",
      "Premier certificat émis (UTC)",
      "Formulaire de mot de passe",
      "Similarité de la page",
      "Politique SPF",
      "Politique DMARC",
      "Sélecteurs DKIM trouvés",
      "Note de posture",
      "Posture vérifiée (UTC)",
    ],
  },
  iso: {
    en: [
      "Reference",
      "Statement",
      "Record type",
      "Event",
      "Recorded (UTC)",
      "Protected domain",
      "Subject",
      "Collected from",
      "Analysis",
      "Severity",
      "Outcome",
    ],
    fr: [
      "Référence",
      "Énoncé",
      "Type d’enregistrement",
      "Événement",
      "Enregistré (UTC)",
      "Domaine protégé",
      "Objet",
      "Recueilli auprès de",
      "Analyse",
      "Gravité",
      "Résultat",
    ],
  },
  nis2: {
    en: [
      "Reference",
      "Statement",
      "Event",
      "Protected domain",
      "Subject",
      "What was detected",
      "Severity",
      "Baseline",
      "Detected (UTC)",
      "Early warning due if significant (UTC, +24 h)",
      "Notification due if significant (UTC, +72 h)",
      "Final report due if notified at 72 h (UTC)",
      "Significant incident? (your decision)",
      "Became aware (UTC, your record)",
      "Early warning sent (UTC)",
      "Notification sent (UTC)",
      "Final report sent (UTC)",
    ],
    fr: [
      "Référence",
      "Énoncé",
      "Événement",
      "Domaine protégé",
      "Objet",
      "Ce qui a été détecté",
      "Gravité",
      "Base initiale",
      "Détecté (UTC)",
      "Alerte précoce due si important (UTC, +24 h)",
      "Notification due si important (UTC, +72 h)",
      "Rapport final dû si notifié à 72 h (UTC)",
      "Incident important? (votre décision)",
      "Prise de connaissance (UTC, votre registre)",
      "Alerte précoce envoyée (UTC)",
      "Notification envoyée (UTC)",
      "Rapport final envoyé (UTC)",
    ],
  },
  law25: {
    en: [
      "Reference",
      "Statement",
      "Mention",
      "Protected domain",
      "Source",
      "Source reference",
      "Matched terms",
      "Severity",
      "State",
      ...REGISTER_ITEMS.map((i) => i.en),
      "Keep until (UTC, item 4 + 5 years)",
    ],
    fr: [
      "Référence",
      "Énoncé",
      "Mention",
      "Domaine protégé",
      "Source",
      "Référence de la source",
      "Termes trouvés",
      "Gravité",
      "État",
      ...REGISTER_ITEMS.map((i) => i.fr),
      "Conserver jusqu’au (UTC, élément 4 + 5 ans)",
    ],
  },
};

/** Lookalikes and posture: the anti-phishing detection mechanism. */
function pciRows(data, lang, f, name) {
  const lead = [f[lang].name, SUPPORTS[lang](f)];
  const looks = data.sightings.map((s) => [
    ...lead,
    L.record[lang].lookalike,
    name(s.domainId),
    s.lookalike,
    yesNo(s.baseline, lang),
    s.firstSeenAt,
    s.lastSeenAt,
    sev(s.severity, lang),
    stateOf(s.state, lang),
    yesNo(s.dns?.resolves, lang),
    s.dns?.mx || [],
    s.cert?.firstIssuedAt || null,
    yesNo(s.http?.hasPasswordForm, lang),
    typeof s.http?.similarity === "number" ? s.http.similarity : null,
    ...Array(5).fill(""),
  ]);
  const postures = data.domains
    .filter((d) => d.posture?.checkedAt)
    .map((d) => [
      ...lead,
      L.record[lang].posture,
      d.name,
      ...Array(11).fill(""),
      d.posture.spf?.present ? d.posture.spf.policy || "" : L.no[lang],
      d.posture.dmarc?.present ? d.posture.dmarc.policy || "" : L.no[lang],
      d.posture.dkim?.selectorsFound || [],
      d.posture.grade || "",
      d.posture.checkedAt,
    ]);
  return [...looks, ...postures];
}

/** Every event: what was collected, how it was analysed, and the outcome. */
function isoRows(data, lang, f, name) {
  return data.events.map((e) => [
    f[lang].name,
    SUPPORTS[lang](f),
    e.kind === "leak_mention" ? L.record[lang].mention : L.record[lang].event,
    String(e._id),
    e.at,
    name(e.domainId),
    subjectOf(e, name(e.domainId)),
    collectedFrom(e, lang),
    kindLabel(e.kind, lang),
    sev(e.severity, lang),
    stateOf(data.states.get(String(e.sightingId || e.mentionId)) || "recorded", lang),
  ]);
}

/** High and critical detections on own domains, with the Article 23(4) clocks. */
function nis2Rows(data, lang, f, name, own) {
  return data.events
    .filter(
      (e) => ["high", "critical"].includes(e.severity) && e.kind !== "gone" && own(e.domainId)
    )
    .map((e) => {
      const d = nis2Deadlines(e.at);
      return [
        f[lang].name,
        SUPPORTS[lang](f),
        String(e._id),
        name(e.domainId),
        subjectOf(e, name(e.domainId)),
        kindLabel(e.kind, lang),
        sev(e.severity, lang),
        yesNo(e.payload?.baseline, lang),
        e.at,
        d.earlyWarning,
        d.notification,
        d.finalReport,
        "",
        "",
        "",
        "",
        "",
      ];
    });
}

/** Leak mentions on own domains as draft register rows (items 2 and 4 known, the rest blank). */
function law25Rows(data, lang, f, name, own) {
  return data.mentions
    .filter((x) => own(x.domainId))
    .map((x) => {
      const source = L.collectedFrom[lang][x.source] || leakSourceLabel(x.source, lang);
      const ref = redactOnion(x.sourceRef);
      const terms = (x.matchedTerms || []).join(", ") || name(x.domainId);
      const circumstances =
        lang === "fr"
          ? `Mention de ${terms} trouvée par Threat Watcher dans ${source} (${ref}).`
          : `Mention of ${terms} found by Threat Watcher in ${source} (${ref}).`;
      return [
        f[lang].name,
        SUPPORTS[lang](f),
        String(x._id),
        name(x.domainId),
        source,
        ref,
        x.matchedTerms || [],
        sev(x.severity, lang),
        stateOf(x.state, lang),
        "",
        circumstances,
        "",
        x.firstSeenAt,
        "",
        "",
        "",
        "",
        addYearsUtc(x.firstSeenAt, 5),
      ];
    });
}

const BUILDERS = { pci: pciRows, iso: isoRows, nis2: nis2Rows, law25: law25Rows };

/**
 * @param {"pci" | "iso" | "nis2" | "law25"} id
 * @param {any} data from collect()
 * @param {Lang} lang
 */
function buildRows(id, data, lang) {
  const f = FRAMEWORKS[id];
  const byId = new Map(data.domains.map((d) => [String(d._id), d]));
  const name = (domainId) => byId.get(String(domainId))?.name || "";
  // Supplier domains (f08) are someone else's; their incidents are not the customer's to report.
  const own = (domainId) => byId.get(String(domainId))?.kind !== "supplier";
  return {
    filename: `${f.file}_${data.period.fromLabel}_${data.period.toLabel}_${lang}.csv`,
    headers: HEADERS[id][lang],
    rows: BUILDERS[id](data, lang, f, name, own),
  };
}

module.exports = { buildRows, HEADERS, LABELS: L, sev, kindLabel };
