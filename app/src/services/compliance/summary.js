/**
 * The PDF summary as plain data: title, account details, and per framework the requirement,
 * counts from the period, what the records show and do not show, and the dated reference.
 * pdf.js only lays it out, so tests can read every word here.
 */

const { FRAMEWORKS, FRAMEWORK_IDS } = require("./frameworks");
const { buildRows } = require("./rows");
const { MAX_ROWS } = require("./collect");

const T = {
  en: {
    title: "Evidence summary for security frameworks",
    subtitle: "Threat Watcher records mapped to PCI DSS, ISO/IEC 27001, NIS2 and Quebec Law 25",
    statement:
      "This summary and its CSV files support evidence for the requirements below. They do not show that any requirement is met. An assessor or auditor decides that, using these records together with the rest of your evidence.",
    account: "Account",
    period: "Period (UTC)",
    to: "to",
    generated: "Generated (UTC)",
    files: "CSV files",
    requirement: "Requirement",
    shows: "What the records show",
    counts: "In the period",
    limits: "What they do not show",
    source: "Reference checked",
    file: "CSV file",
    page: (n, total) => `Page ${n} of ${total}`,
    truncated: (n) =>
      `This period holds more records than one export carries; each list stops at ${n} rows. Export a shorter period for the rest.`,
    c: {
      lookalikes: "Lookalikes detected",
      critHigh: "Of which critical or high",
      mx: "Set up to receive mail (MX)",
      password: "With a password form",
      posture: "Domains with an email posture check",
      events: "Events recorded",
      leaks: "Of which leak mentions",
      sources: "Sources the events came from",
      candidates: "Candidate detections (high or critical)",
      critical: "Of which critical",
      drafts: "Draft register rows (leak mentions)",
    },
  },
  fr: {
    title: "Sommaire de la preuve pour les référentiels de sécurité",
    subtitle:
      "Données de Threat Watcher mises en correspondance avec PCI DSS, ISO/IEC 27001, NIS2 et la Loi 25 du Québec",
    statement:
      "Ce sommaire et ses fichiers CSV appuient la preuve à l’égard des exigences ci-dessous. Ils ne montrent pas qu’une exigence est respectée. L’évaluateur ou l’auditeur en décide, à partir de ces données et du reste de votre preuve.",
    account: "Compte",
    period: "Période (UTC)",
    to: "au",
    generated: "Produit le (UTC)",
    files: "Fichiers CSV",
    requirement: "Exigence",
    shows: "Ce que montrent les données",
    counts: "Pendant la période",
    limits: "Ce qu’elles ne montrent pas",
    source: "Référence vérifiée",
    file: "Fichier CSV",
    page: (n, total) => `Page ${n} de ${total}`,
    truncated: (n) =>
      `Cette période compte plus d’enregistrements qu’une exportation n’en contient; chaque liste s’arrête à ${n} lignes. Exportez une période plus courte pour le reste.`,
    c: {
      lookalikes: "Sosies détectés",
      critHigh: "Dont critiques ou élevés",
      mx: "Prêts à recevoir du courriel (MX)",
      password: "Avec un formulaire de mot de passe",
      posture: "Domaines dont la posture courriel a été vérifiée",
      events: "Événements enregistrés",
      leaks: "Dont mentions dans une fuite",
      sources: "Sources des événements",
      candidates: "Détections candidates (élevées ou critiques)",
      critical: "Dont critiques",
      drafts: "Lignes provisoires du registre (mentions dans une fuite)",
    },
  },
};

const fmtNumber = (n, lang) =>
  n.toLocaleString(lang === "fr" ? "fr-CA" : "en-CA").replace(/\u202f|\u00a0/g, " ");
const fmtUtc = (d) => d.toISOString().slice(0, 16).replace("T", " ");

/** Counts for one framework, read from the same rows the CSV holds. */
function countsFor(id, data, lang) {
  const c = T[lang].c;
  const n = (v) => fmtNumber(v, lang);
  const rows = buildRows(id, data, lang).rows;
  if (id === "pci") {
    const s = data.sightings;
    return [
      [c.lookalikes, n(s.length)],
      [c.critHigh, n(s.filter((x) => ["critical", "high"].includes(x.severity)).length)],
      [c.mx, n(s.filter((x) => x.dns?.mx?.length).length)],
      [c.password, n(s.filter((x) => x.http?.hasPasswordForm).length)],
      [c.posture, n(data.domains.filter((d) => d.posture?.checkedAt).length)],
    ];
  }
  if (id === "iso") {
    const sources = [...new Set(rows.map((r) => r[7]).filter(Boolean))].sort();
    return [
      [c.events, n(rows.length)],
      [c.leaks, n(data.events.filter((e) => e.kind === "leak_mention").length)],
      [c.sources, sources.join(", ") || "0"],
    ];
  }
  if (id === "nis2") {
    const ids = new Set(rows.map((r) => r[2]));
    const critical = data.events.filter((e) => ids.has(String(e._id)) && e.severity === "critical");
    return [
      [c.candidates, n(rows.length)],
      [c.critical, n(critical.length)],
    ];
  }
  return [[c.drafts, n(rows.length)]];
}

/**
 * @param {any} data from collect()
 * @param {"en" | "fr"} lang
 * @param {{ account: string, generatedAt: Date }} meta
 */
function buildSummary(data, lang, meta) {
  const t = T[lang];
  const sections = FRAMEWORK_IDS.map((id) => {
    const f = FRAMEWORKS[id][lang];
    return {
      id,
      name: f.name,
      requirement: f.requirement,
      shows: f.shows,
      counts: countsFor(id, data, lang),
      limits: f.limits,
      statement: f.statement,
      source: f.source,
      file: buildRows(id, data, lang).filename,
    };
  });
  return {
    lang,
    title: t.title,
    subtitle: t.subtitle,
    statement: t.statement,
    meta: [
      [t.account, meta.account],
      [t.period, `${data.period.fromLabel} ${t.to} ${data.period.toLabel}`],
      [t.generated, fmtUtc(meta.generatedAt)],
      [t.files, String(sections.length)],
    ],
    labels: {
      requirement: t.requirement,
      shows: t.shows,
      counts: t.counts,
      limits: t.limits,
      source: t.source,
      file: t.file,
    },
    notes: data.truncated ? [t.truncated(fmtNumber(MAX_ROWS, lang))] : [],
    sections,
    page: t.page,
  };
}

module.exports = { buildSummary };
