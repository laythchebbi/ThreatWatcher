/**
 * The four frameworks the evidence export maps to, in English and French.
 *
 * Every reference was checked on 2026-11-29; `source` says against what. The texts paraphrase the
 * requirements rather than quote them. Wording rule: the records "support evidence for" a
 * requirement; nothing here says the organisation is compliant (BANNED, enforced by tests).
 * Design: docs/superpowers/specs/2026-11-29-compliance-evidence-design.md
 */

const CHECKED_ON = "2026-11-29";

/** Words no export may use: an assessor, not the tool, decides whether a requirement is met. */
const BANNED = /compliant|\bconformes?\b/i;

const FRAMEWORKS = {
  pci: {
    id: "pci",
    file: "pci-dss-5.4.1",
    checkedOn: CHECKED_ON,
    en: {
      name: "PCI DSS v4.0.1, requirement 5.4.1",
      short: "PCI DSS 5.4.1",
      requirement:
        "Requirement 5.4.1 asks for processes and automated mechanisms that detect phishing attacks and protect personnel against them. It has applied since 31 March 2025; before that date it was a best practice.",
      shows:
        "The records show an automated mechanism that looks for lookalike domains registered against your domains, flags those set up to receive mail or to host a login page, and checks your own SPF, DKIM and DMARC records.",
      limits:
        "They show nothing about mail filtering, staff training, or how staff are protected once a lure reaches them.",
      statement:
        "These records support evidence for PCI DSS v4.0.1 requirement 5.4.1. They do not show that the requirement is met; the assessor decides.",
      source:
        "Checked 2026-11-29 against the requirement table quoted on Microsoft Learn (Microsoft Entra ID and PCI-DSS Requirement 5) and the PCI SSC blog (v4.0.1 published June 2024). Check it against your licensed copy of the standard.",
    },
    fr: {
      name: "PCI DSS v4.0.1, exigence 5.4.1",
      short: "PCI DSS 5.4.1",
      requirement:
        "L’exigence 5.4.1 demande des processus et des mécanismes automatisés qui détectent les attaques par hameçonnage et en protègent le personnel. Elle s’applique depuis le 31 mars 2025; avant cette date, c’était une pratique exemplaire.",
      shows:
        "Les données montrent un mécanisme automatisé qui cherche les domaines sosies enregistrés contre vos domaines, signale ceux qui sont prêts à recevoir du courriel ou à héberger une page de connexion, et vérifie vos propres enregistrements SPF, DKIM et DMARC.",
      limits:
        "Elles ne montrent rien du filtrage du courriel, de la formation du personnel ni de la protection du personnel une fois qu’un leurre l’atteint.",
      statement:
        "Ces données appuient la preuve à l’égard de l’exigence 5.4.1 de PCI DSS v4.0.1. Elles ne montrent pas que l’exigence est respectée; l’évaluateur en décide.",
      source:
        "Vérifié le 2026-11-29 avec le tableau des exigences cité sur Microsoft Learn (Microsoft Entra ID and PCI-DSS Requirement 5) et le blogue du PCI SSC (v4.0.1 publiée en juin 2024). À vérifier dans votre exemplaire sous licence de la norme.",
    },
  },

  iso: {
    id: "iso",
    file: "iso27001-a5.7",
    checkedOn: CHECKED_ON,
    en: {
      name: "ISO/IEC 27001:2022, Annex A control 5.7 Threat intelligence",
      short: "ISO 27001 A.5.7",
      requirement:
        "Control 5.7 expects information about information security threats to be collected and analysed to produce threat intelligence. This is a paraphrase; the standard's text is not reproduced.",
      shows:
        "Each record shows threat information collected for your domains (certificate logs, DNS, registration data, web pages, leak sources), the analysis applied to it (event kind and severity) and the outcome (open, dismissed or ignored).",
      limits:
        "They cover only what this tool collects. How your organisation uses the intelligence, who receives it, and the rest of your threat intelligence process are outside them.",
      statement:
        "These records support evidence for ISO/IEC 27001:2022 Annex A control 5.7. They do not show that the control is effective; the auditor decides.",
      source:
        "Checked 2026-11-29: title and edition (2022-10; Amd 1:2024, climate action changes) on iso.org. The control text is paraphrased. Check it against your licensed copy of the standard.",
    },
    fr: {
      name: "ISO/IEC 27001:2022, annexe A, mesure 5.7 Threat intelligence (renseignement sur les menaces)",
      short: "ISO 27001 A.5.7",
      requirement:
        "La mesure 5.7 demande que l’information sur les menaces à la sécurité de l’information soit recueillie et analysée pour produire du renseignement sur les menaces. Il s’agit d’une paraphrase; le texte de la norme n’est pas reproduit.",
      shows:
        "Chaque enregistrement montre l’information sur les menaces recueillie pour vos domaines (journaux de certificats, DNS, données d’enregistrement, pages web, sources de fuites), l’analyse qui lui a été appliquée (type d’événement et gravité) et le résultat (ouvert, rejeté ou ignoré).",
      limits:
        "Elles ne couvrent que ce que l’outil recueille. L’usage que votre organisation fait du renseignement, qui le reçoit et le reste de votre processus de renseignement sur les menaces n’en font pas partie.",
      statement:
        "Ces données appuient la preuve à l’égard de la mesure 5.7 de l’annexe A d’ISO/IEC 27001:2022. Elles ne montrent pas que la mesure est efficace; l’auditeur en décide.",
      source:
        "Vérifié le 2026-11-29 : titre et édition (2022-10; Amd 1:2024, changements liés à l’action climatique) sur iso.org. Le texte de la mesure est paraphrasé et le titre français n’est pas officiel. À vérifier dans votre exemplaire sous licence de la norme.",
    },
  },

  nis2: {
    id: "nis2",
    file: "nis2-art23-timeline",
    checkedOn: CHECKED_ON,
    en: {
      name: "NIS2, Directive (EU) 2022/2555, Article 23 reporting timeline",
      short: "NIS2 Art. 23",
      requirement:
        "Article 23(4) sets the reporting steps for a significant incident: an early warning within 24 hours of becoming aware of it, an incident notification within 72 hours, an intermediate report on request, and a final report not later than one month after the incident notification.",
      shows:
        "The timeline lists each high or critical detection in the period with the latest dates those steps would fall due if the detection were the moment you became aware of a significant incident. The final report date assumes the notification went out at the 72 hour mark.",
      limits:
        "A detection is not a significant incident by itself (Article 23(3)). Your organisation decides whether one occurred and when it became aware of it, and submits the reports to its CSIRT or competent authority. National transposition may add details. Trust service providers have 24 hours for the notification, which the timeline does not model.",
      statement:
        "These records support evidence for the Article 23 reporting timeline of Directive (EU) 2022/2555. They are candidates, not reported incidents.",
      source:
        "Checked 2026-11-29 on EUR-Lex, OJ L 333, 27.12.2022, p. 80, English and French texts. Member states apply it from 18 October 2024 (Article 41).",
    },
    fr: {
      name: "NIS2, directive (UE) 2022/2555, échéancier de l’article 23",
      short: "NIS2 art. 23",
      requirement:
        "L’article 23, paragraphe 4, prévoit les étapes de déclaration d’un incident important : une alerte précoce dans les 24 heures après en avoir eu connaissance, une notification d’incident dans les 72 heures, un rapport intermédiaire sur demande et un rapport final au plus tard un mois après la notification d’incident.",
      shows:
        "L’échéancier présente chaque détection de gravité élevée ou critique de la période, avec les dates limites de ces étapes si la détection était le moment où vous avez eu connaissance d’un incident important. La date du rapport final suppose que la notification est partie à la 72e heure.",
      limits:
        "Une détection n’est pas en soi un incident important (article 23, paragraphe 3). Votre organisation décide s’il y en a eu un et quand elle en a eu connaissance, et soumet les rapports à son CSIRT ou à l’autorité compétente. La transposition nationale peut ajouter des précisions. Les prestataires de services de confiance ont 24 heures pour la notification, ce que l’échéancier ne modélise pas.",
      statement:
        "Ces données appuient la preuve à l’égard de l’échéancier de l’article 23 de la directive (UE) 2022/2555. Ce sont des candidats, pas des incidents déclarés.",
      source:
        "Vérifié le 2026-11-29 sur EUR-Lex, JO L 333 du 27.12.2022, p. 80, textes français et anglais. Les États membres l’appliquent depuis le 18 octobre 2024 (article 41).",
    },
  },

  law25: {
    id: "law25",
    file: "law25-register",
    checkedOn: CHECKED_ON,
    en: {
      name: "Quebec Law 25, register of confidentiality incidents",
      short: "Law 25 register",
      requirement:
        "Under section 3.8 of the Act respecting the protection of personal information in the private sector, an enterprise keeps a register of confidentiality incidents and sends a copy to the Commission d’accès à l’information on request. Section 7 of the Regulation respecting confidentiality incidents lists its eight items; section 8 requires keeping them up to date for at least five years after the organisation became aware of the incident.",
      shows:
        "Each leak mention in the period becomes a draft register row, with the circumstances and the date Threat Watcher first saw it filled in, and the date until which the row must be kept.",
      limits:
        "A mention is a lead. It belongs in the register only if it is a confidentiality incident under section 3.6 (access, use or communication not authorized by law, loss, or any other breach in the protection of personal information) involving personal information your organisation holds. Items 1, 3, 5, 6, 7 and 8 are yours to fill in.",
      statement:
        "These records support evidence for the register of confidentiality incidents required by section 3.8. They are draft rows, not register entries.",
      source:
        "Checked 2026-11-29 against the French texts published by Publications du Québec: S.Q. 2021, c. 25, s. 103 (sections 3.5 to 3.8), and O.C. 1761-2022, Gazette officielle du Québec, Part 2, 14 December 2022 (sections 7 to 9; in force 29 December 2022). English labels are a translation.",
    },
    fr: {
      name: "Loi 25 (Québec), registre des incidents de confidentialité",
      short: "Registre Loi 25",
      requirement:
        "Selon l’article 3.8 de la Loi sur la protection des renseignements personnels dans le secteur privé, l’entreprise tient un registre des incidents de confidentialité et en transmet une copie à la Commission d’accès à l’information sur demande. L’article 7 du Règlement sur les incidents de confidentialité en énumère les huit éléments; l’article 8 exige de les tenir à jour et de les conserver au moins cinq ans après la prise de connaissance de l’incident.",
      shows:
        "Chaque mention dans une fuite au cours de la période devient une ligne provisoire du registre, avec les circonstances et la date où Threat Watcher l’a vue en premier, et la date jusqu’à laquelle la ligne doit être conservée.",
      limits:
        "Une mention est une piste. Elle n’a sa place au registre que s’il s’agit d’un incident de confidentialité au sens de l’article 3.6 (accès, utilisation ou communication non autorisés par la loi, perte ou toute autre atteinte à la protection d’un renseignement personnel) touchant des renseignements personnels que votre organisation détient. Les éléments 1, 3, 5, 6, 7 et 8 sont à remplir par vous.",
      statement:
        "Ces données appuient la preuve à l’égard du registre des incidents de confidentialité exigé par l’article 3.8. Ce sont des lignes provisoires, pas des inscriptions au registre.",
      source:
        "Vérifié le 2026-11-29 avec les textes publiés par Publications du Québec : L.Q. 2021, c. 25, art. 103 (articles 3.5 à 3.8), et décret 1761-2022, Gazette officielle du Québec, Partie 2, 14 décembre 2022 (articles 7 à 9; en vigueur le 29 décembre 2022).",
    },
  },
};

/** @type {Array<"pci" | "iso" | "nis2" | "law25">} */
const FRAMEWORK_IDS = ["pci", "iso", "nis2", "law25"];

/** Regulation respecting confidentiality incidents, section 7, items 1 to 8 (paraphrased). */
const REGISTER_ITEMS = [
  {
    en: "1 Personal information concerned (or why it cannot be described)",
    fr: "1 Renseignements personnels visés (ou raison de l’impossibilité de les décrire)",
  },
  { en: "2 Circumstances of the incident", fr: "2 Circonstances de l’incident" },
  {
    en: "3 Date or period of the incident (or an approximation)",
    fr: "3 Date ou période de l’incident (ou approximation)",
  },
  {
    en: "4 Date or period the organisation became aware of it",
    fr: "4 Date ou période de la prise de connaissance de l’incident",
  },
  {
    en: "5 Number of persons concerned (or an approximation)",
    fr: "5 Nombre de personnes concernées (ou approximation)",
  },
  {
    en: "6 Elements showing whether there is a risk of serious injury",
    fr: "6 Éléments permettant de conclure à l’existence ou non d’un risque de préjudice sérieux",
  },
  {
    en: "7 If a risk of serious injury: dates of the notices to the Commission and to the persons concerned, and any public notice with its reason",
    fr: "7 Si risque de préjudice sérieux : dates des avis à la Commission et aux personnes concernées, et avis publics avec leur raison",
  },
  {
    en: "8 Measures taken to reduce the risk of injury",
    fr: "8 Mesures prises pour diminuer les risques de préjudice",
  },
];

module.exports = { FRAMEWORKS, FRAMEWORK_IDS, REGISTER_ITEMS, CHECKED_ON, BANNED };
