// Report wording in English and Quebec French, and the number and date formats for each.
// French rules (OQLF): no-break space before ":" and inside « », none before ; ! ?,
// decimal comma, no-break space before % and units, "1er" for the first of the month.

const NB = "\u00a0";

const STRINGS = {
  en: {
    brand: "THREAT WATCHER",
    tagline: "OPS // REPORT",
    titleMonthly: "Monthly report",
    titleQuarterly: "Quarterly report",
    editionFull: "Full edition",
    editionShareable: "Shareable edition, no leak data",
    editionFullShort: "FULL EDITION",
    editionShareableShort: "SHAREABLE EDITION",
    generated: "Generated",
    timezone: "Time zone",
    preparedFor: "Prepared for",
    watched: "Watched domains",
    kpiNew: "New lookalikes",
    kpiNewSub: "first seen in the period",
    kpiSevere: "High or critical",
    kpiSevereSub: "of the new lookalikes",
    kpiDetect: "Median time to detect",
    kpiDetectSub: "from registration",
    kpiStopped: "Stopped resolving",
    kpiStoppedSub: "no longer answer in DNS",
    s1: "New lookalike domains",
    s1Lede:
      "Lookalikes first seen in the period. Domains found by the first scan of a watched domain are left out, since they existed before monitoring began. A lookalike resembles your domain; it is not by itself proof of an attack.",
    s1None: "No new lookalikes in this period.",
    s1Top: "Most severe first",
    s1More: "{n} more in the lookalikes CSV file.",
    colDomain: "Watched domain",
    colNew: "New",
    colSevere: "High/critical",
    colLive: "Resolving now",
    colMedian: "Median time to detect",
    colLookalike: "Lookalike",
    colSeverity: "Severity",
    colFirstSeen: "First seen",
    colRegistered: "Registered",
    colDetect: "Time to detect",
    colDetectShort: "Time to detect",
    colState: "State",
    sevLow: "Low",
    sevMedium: "Medium",
    sevHigh: "High",
    sevCritical: "Critical",
    stateOpen: "Open",
    stateDismissed: "Dismissed",
    stateIgnored: "Ignored",
    s2: "Time to detect",
    s2Lede:
      "From the registration date published by the registry (RDAP) to the first sighting by Threat Watcher.",
    median: "Median",
    p90: "90th percentile",
    within24: "Within 24 hours",
    known: "Registration date known for {k} of {n} new lookalikes.",
    s2None: "No registration date was available for this period's lookalikes.",
    bucketDay: "Under 1 day",
    bucketWeek: "1 to under 7 days",
    bucketMonth: "7 to under 30 days",
    bucketOver: "30 days or more",
    s3: "Takedowns",
    s3Lede: "Takedown requests for lookalikes and their outcome.",
    colReported: "Reported",
    colRemoved: "Removed",
    colRefused: "Refused",
    colOpen: "Still open",
    colRemoval: "Median time to removal",
    s3Empty:
      "Takedown requests are not tracked in Threat Watcher today, so this section has no figures.",
    s4: "Email posture trend",
    s4Lede:
      "Grade from the weekly SPF, DKIM and DMARC check of each watched domain. A is the best grade, F the worst.",
    colStart: "Start",
    colEnd: "End",
    colChecks: "Checks",
    colTrend: "Trend",
    noEarlier: "No earlier check on record.",
    notChecked: "Not checked yet",
    noDomains: "No watched domain yet.",
    weakEvents: "Weak-posture alerts",
    s5: "Actions taken",
    s5Lede: "Triage done in Threat Watcher during the period.",
    actDismissed: "Lookalikes dismissed",
    actIgnored: "Lookalikes ignored",
    actReopened: "Lookalikes reopened",
    actMentionDismissed: "Leak mentions dismissed",
    actMentionReopened: "Leak mentions reopened",
    stateToday: "Current state of this period's new lookalikes",
    s6: "Leak mentions",
    s6Lede:
      "Mentions of your terms on watched dark web pages and in Have I Been Pwned breaches, first seen in the period. Excerpts stay in the app.",
    s6None: "No leak mentions in this period.",
    colSource: "Source",
    colTerms: "Matched terms",
    colRef: "Reference",
    srcDarkweb: "Dark web",
    srcHibp: "Have I Been Pwned",
    footerPage: "Page {i} of {n}",
    na: "n/a",
    yes: "yes",
    no: "no",
    unitHours: "h",
    unitDays: "days",
    unitDay: "day",
    csvSection: "section",
    csvDomain: "domain",
    csvMetric: "metric",
    csvValue: "value",
    csvNote: "note",
    csvAll: "all",
    csvNoData: "not tracked",
    csvKnown: "Registration date known",
    csvLookalikeHeader:
      "watched_domain,lookalike,severity,first_seen_utc,registered_utc,time_to_detect_hours,registrar,resolves,login_form,state",
    mailSubject: "Threat Watcher {title}, {period}",
    mailIntro: "Your report for {range} is attached as a PDF, with the data in two CSV files.",
    mailFigures: "New lookalikes: {n}. High or critical: {s}. Median time to detect: {d}.",
    mailLeaks: "Leak mentions: {n}.",
    mailFullNote:
      "This edition includes leak data. Choose the shareable edition in Settings to forward it.",
    mailShareableNote: "This is the shareable edition: it holds no leak data.",
    mailSettings: "Change or stop these reports in Settings, under Reports.",
    mailButton: "Report settings",
  },
  fr: {
    brand: "THREAT WATCHER",
    tagline: "OPS // RAPPORT",
    titleMonthly: "Rapport mensuel",
    titleQuarterly: "Rapport trimestriel",
    editionFull: "Édition complète",
    editionShareable: "Édition partageable, sans données de fuite",
    editionFullShort: "ÉDITION COMPLÈTE",
    editionShareableShort: "ÉDITION PARTAGEABLE",
    generated: "Produit le",
    timezone: "Fuseau horaire",
    preparedFor: "Préparé pour",
    watched: "Domaines surveillés",
    kpiNew: "Nouveaux domaines sosies",
    kpiNewSub: "vus pendant la période",
    kpiSevere: "Gravité élevée ou critique",
    kpiSevereSub: "parmi les nouveaux sosies",
    kpiDetect: "Délai médian de détection",
    kpiDetectSub: "depuis l'enregistrement",
    kpiStopped: "Ne résolvent plus",
    kpiStoppedSub: "n'ont plus de résolution DNS",
    s1: "Nouveaux domaines sosies",
    s1Lede:
      "Domaines sosies vus pour la première fois pendant la période. Ceux que la première analyse d'un domaine surveillé a trouvés sont exclus, puisqu'ils existaient avant le début de la surveillance. Un domaine sosie ressemble au vôtre; cela ne prouve pas à lui seul une attaque.",
    s1None: "Aucun nouveau domaine sosie pendant la période.",
    s1Top: "Les plus graves d'abord",
    s1More: "{n} autres dans le fichier CSV des domaines sosies.",
    colDomain: "Domaine surveillé",
    colNew: "Nouveaux",
    colSevere: "Élevés/critiques",
    colLive: "Résolvent",
    colMedian: "Délai médian",
    colLookalike: "Domaine sosie",
    colSeverity: "Gravité",
    colFirstSeen: "Détecté le",
    colRegistered: "Enregistré le",
    colDetect: "Délai de détection",
    colDetectShort: "Délai",
    colState: "État",
    sevLow: "Faible",
    sevMedium: "Moyenne",
    sevHigh: "Élevée",
    sevCritical: "Critique",
    stateOpen: "Ouvert",
    stateDismissed: "Écarté",
    stateIgnored: "Ignoré",
    s2: "Délai de détection",
    s2Lede:
      "De la date d'enregistrement publiée par le registre (RDAP) à la première détection par Threat Watcher.",
    median: "Médiane",
    p90: "90e centile",
    within24: "En moins de 24 heures",
    known: "Date d'enregistrement connue pour {k} des {n} nouveaux domaines sosies.",
    s2None:
      "Aucune date d'enregistrement n'était disponible pour les domaines sosies de la période.",
    bucketDay: "Moins d'un jour",
    bucketWeek: "De 1 à moins de 7 jours",
    bucketMonth: "De 7 à moins de 30 jours",
    bucketOver: "30 jours ou plus",
    s3: "Demandes de retrait",
    s3Lede: "Demandes de retrait visant des domaines sosies et leur issue.",
    colReported: "Signalés",
    colRemoved: "Retirés",
    colRefused: "Refusés",
    colOpen: "En cours",
    colRemoval: "Délai médian de retrait",
    s3Empty:
      "Threat Watcher ne suit pas encore les demandes de retrait; cette section ne contient donc aucun chiffre.",
    s4: "Évolution de la sécurité du courriel",
    s4Lede:
      "Note issue de la vérification hebdomadaire SPF, DKIM et DMARC de chaque domaine surveillé. A est la meilleure note, F la pire.",
    colStart: "Début",
    colEnd: "Fin",
    colChecks: "Vérifications",
    colTrend: "Évolution",
    noEarlier: "Aucune vérification antérieure enregistrée.",
    notChecked: "Pas encore vérifié",
    noDomains: "Aucun domaine surveillé pour l'instant.",
    weakEvents: "Alertes de posture faible",
    s5: "Mesures prises",
    s5Lede: "Tri effectué dans Threat Watcher pendant la période.",
    actDismissed: "Domaines sosies écartés",
    actIgnored: "Domaines sosies ignorés",
    actReopened: "Domaines sosies rouverts",
    actMentionDismissed: "Mentions de fuite écartées",
    actMentionReopened: "Mentions de fuite rouvertes",
    stateToday: "État actuel des nouveaux domaines sosies de la période",
    s6: "Mentions dans des fuites",
    s6Lede:
      "Mentions de vos termes dans des pages surveillées du Web clandestin et dans des fuites répertoriées par Have I Been Pwned, vues pour la première fois pendant la période. Les extraits restent dans l'application.",
    s6None: "Aucune mention pendant la période.",
    colSource: "Source",
    colTerms: "Termes trouvés",
    colRef: "Référence",
    srcDarkweb: "Web clandestin",
    srcHibp: "Have I Been Pwned",
    footerPage: "Page {i} de {n}",
    na: "n.d.",
    yes: "oui",
    no: "non",
    unitHours: "h",
    unitDays: "jours",
    unitDay: "jour",
    csvSection: "section",
    csvDomain: "domaine",
    csvMetric: "mesure",
    csvValue: "valeur",
    csvNote: "note",
    csvAll: "tous",
    csvNoData: "non suivi",
    csvKnown: "Date d'enregistrement connue",
    csvLookalikeHeader:
      "domaine_surveille;domaine_sosie;gravite;vu_le_utc;enregistre_le_utc;delai_detection_heures;registraire;resout;formulaire_connexion;etat",
    mailSubject: "{title} Threat Watcher, {period}",
    mailIntro:
      "Votre rapport pour la période {range} est joint en PDF, avec les données dans deux fichiers CSV.",
    mailFigures: `Nouveaux domaines sosies${NB}: {n}. Gravité élevée ou critique${NB}: {s}. Délai médian de détection${NB}: {d}.`,
    mailLeaks: `Mentions dans des fuites${NB}: {n}.`,
    mailFullNote:
      "Cette édition contient des données de fuite. Choisissez l'édition partageable dans les paramètres pour la transmettre.",
    mailShareableNote: `Ceci est l'édition partageable${NB}: elle ne contient aucune donnée de fuite.`,
    mailSettings: "Pour modifier ou arrêter ces rapports, ouvrez Settings, puis Reports.",
    mailButton: "Paramètres des rapports",
  },
};

const MONTHS = {
  en: "January February March April May June July August September October November December".split(
    " "
  ),
  fr: "janvier février mars avril mai juin juillet août septembre octobre novembre décembre".split(
    " "
  ),
};

/** @param {"en"|"fr"} lang */
function formatter(lang) {
  const L = lang === "fr" ? "fr" : "en";
  const S = STRINGS[L];
  const locale = L === "fr" ? "fr-CA" : "en-CA";

  /** @param {string} key @param {Record<string, string|number>} [vars] */
  const t = (key, vars = {}) =>
    String(S[key] ?? key).replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));

  const num = (n, digits = 0) =>
    new Intl.NumberFormat(locale, { maximumFractionDigits: digits, minimumFractionDigits: 0 })
      .format(n)
      .replace(/\u202f/g, NB);

  const pct = (x) =>
    L === "fr" ? `${num(Math.round(x * 100))}${NB}%` : `${num(Math.round(x * 100))}%`;

  const sep = L === "fr" ? NB : " ";
  const duration = (hours) => {
    if (hours == null || !Number.isFinite(hours)) return S.na;
    if (hours < 48) return `${num(hours, 1)}${sep}${S.unitHours}`;
    const days = hours / 24;
    return `${num(days, days >= 100 ? 0 : 1)}${sep}${days === 1 ? S.unitDay : S.unitDays}`;
  };

  /** Local calendar date of an instant in `tz`. */
  const parts = (d, tz) => {
    const p = new Intl.DateTimeFormat("en-US", {
      timeZone: tz,
      year: "numeric",
      month: "numeric",
      day: "numeric",
    }).formatToParts(d);
    const get = (k) => Number(p.find((x) => x.type === k)?.value);
    return { y: get("year"), m: get("month"), d: get("day") };
  };

  const date = (d, tz = "UTC") => {
    const { y, m, d: day } = parts(d, tz);
    if (L === "fr") return `${day === 1 ? "1er" : day}${NB}${MONTHS.fr[m - 1]} ${y}`;
    return `${MONTHS.en[m - 1]} ${day}, ${y}`;
  };

  const isoDate = (d) => (d ? new Date(d).toISOString().slice(0, 10) : "");

  const periodName = (p) => {
    if (p.cadence === "quarterly")
      return L === "fr"
        ? `${p.quarter === 1 ? "1er" : `${p.quarter}e`} trimestre ${p.year}`
        : `Q${p.quarter} ${p.year}`;
    return `${MONTHS[L][p.month - 1]} ${p.year}`;
  };

  const range = (p) => {
    const a = date(p.start, p.tz);
    const b = date(new Date(p.end.getTime() - 1), p.tz);
    return L === "fr" ? `du ${a} au ${b}` : `${a} to ${b}`;
  };

  const title = (p) => (p.cadence === "quarterly" ? S.titleQuarterly : S.titleMonthly);
  const severity = (s) => S[`sev${s.charAt(0).toUpperCase()}${s.slice(1)}`] || s;
  const state = (s) => S[`state${s.charAt(0).toUpperCase()}${s.slice(1)}`] || s;

  return {
    lang: L,
    t,
    num,
    pct,
    duration,
    date,
    isoDate,
    periodName,
    range,
    title,
    severity,
    state,
  };
}

module.exports = { STRINGS, formatter, NB };
