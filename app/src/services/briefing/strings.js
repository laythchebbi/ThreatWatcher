// Card wording in English and Quebec French. No em or en dashes anywhere (a test checks).
// French: guillemets with no-break spaces inside, a no-break space before a colon, none before ? or !.

const NB = "\u00a0";
const AP = "\u2019";

/** @typedef {"en"|"fr"} Lang */

const LANGS = /** @type {const} */ (["en", "fr"]);

/** Quote a string the way each language does. */
const q = (s, lang) => (lang === "fr" ? `«${NB}${s}${NB}»` : `“${s}”`);

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

const SCRIPTS = [
  ["Cyrillic", "Cyrillic", "cyrillique"],
  ["Greek", "Greek", "grecque"],
  ["Armenian", "Armenian", "arménienne"],
  ["Hebrew", "Hebrew", "hébraïque"],
  ["Arabic", "Arabic", "arabe"],
];

/**
 * A noun phrase for one character, without article, with the French gender.
 * @returns {{ en: string, fr: string, g: "m"|"f" }}
 */
function charNoun(ch) {
  if (/^[0-9]$/.test(ch)) return { en: `number ${ch}`, fr: `chiffre ${ch}`, g: "m" };
  if (ch === "-") return { en: "hyphen", fr: `trait d${AP}union`, g: "m" };
  if (ch === ".") return { en: "dot", fr: "point", g: "m" };
  if (ch === "_") return { en: "underscore", fr: "trait de soulignement", g: "m" };
  if (/^[a-z]$/.test(ch))
    return { en: `letter ${q(ch, "en")}`, fr: `lettre ${q(ch, "fr")}`, g: "f" };
  for (const [script, en, fr] of SCRIPTS)
    if (new RegExp(`^\\p{Script=${script}}$`, "u").test(ch))
      return { en: `${en} letter ${q(ch, "en")}`, fr: `lettre ${fr} ${q(ch, "fr")}`, g: "f" };
  if (/^\p{L}$/u.test(ch)) {
    const accented = ch.normalize("NFD").length > 1;
    return accented
      ? { en: `accented letter ${q(ch, "en")}`, fr: `lettre accentuée ${q(ch, "fr")}`, g: "f" }
      : { en: `letter ${q(ch, "en")}`, fr: `lettre ${q(ch, "fr")}`, g: "f" };
  }
  const cp = `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`;
  return { en: `character ${q(ch, "en")} (${cp})`, fr: `caractère ${q(ch, "fr")} (${cp})`, g: "m" };
}

const single = (s) => Array.from(s).length === 1;

/** "the letter “o”" / "la lettre « o »", or the quoted text when it is longer than one character. */
function the(s, lang) {
  if (!single(s)) return q(s, lang);
  const n = charNoun(s);
  if (lang === "en") return `the ${n.en}`;
  return `${n.g === "f" ? "la" : "le"} ${n.fr}`;
}

/** "a dot" / "un point". */
function a(s, lang) {
  const n = charNoun(s);
  if (lang === "en") return `${/^[aeiou]/.test(n.en) ? "an" : "a"} ${n.en}`;
  return `${n.g === "f" ? "une" : "un"} ${n.fr}`;
}

/** French "de" + article: "du trait", "de la lettre", "de « m »". */
function deThe(s) {
  const t = the(s, "fr");
  if (t.startsWith("le ")) return `du ${t.slice(3)}`;
  return `de ${t}`;
}

const isPlainAscii = (s) => /^[\x20-\x7e]*$/.test(s);

/** One line of "How to spot it" for one change from diff.js. */
function changeLine(change, lang) {
  const fr = lang === "fr";
  switch (change.kind) {
    case "sub": {
      const lookalike = single(change.to) && !isPlainAscii(change.to) && /^\p{L}$/u.test(change.to);
      // A substituted single character keeps "a" not "the": "A dot in place of the hyphen."
      const to = single(change.to) && isPlainAscii(change.to) && !/^[a-z0-9]$/.test(change.to);
      const head = to ? a(change.to, lang) : the(change.to, lang);
      const tail = lookalike ? (fr ? " Elles se ressemblent." : " They look alike.") : "";
      return fr
        ? `${cap(head)} à la place ${deThe(change.from)}.${tail}`
        : `${cap(head)} in place of ${the(change.from, lang)}.${tail}`;
    }
    case "swap":
      return fr
        ? `${q(change.from, lang)} écrit ${q(change.to, lang)}.`
        : `${q(change.from, lang)} written as ${q(change.to, lang)}.`;
    case "added":
      if (single(change.text))
        return fr
          ? `${cap(a(change.text, lang))} en trop.`
          : `An extra ${charNoun(change.text).en}.`;
      return fr
        ? `Texte ajouté${NB}: ${q(change.text, lang)}.`
        : `Extra text: ${q(change.text, lang)}.`;
    case "missing":
      if (single(change.text))
        return fr
          ? `Il manque ${the(change.text, lang)}.`
          : `${cap(the(change.text, lang))} is missing.`;
      return fr
        ? `Texte manquant${NB}: ${q(change.text, lang)}.`
        : `Missing text: ${q(change.text, lang)}.`;
    case "ending":
      return fr
        ? `Se termine par ${q(change.to, lang)} au lieu de ${q(change.from, lang)}.`
        : `Ends in ${q(change.to, lang)} instead of ${q(change.from, lang)}.`;
    default:
      return fr
        ? "Un autre nom, fait pour ressembler au nôtre."
        : "A different name made to look like ours.";
  }
}

/** "d’Acme" before a vowel, "de Northwind" otherwise. */
const deName = (name) => (/^[aeiouyhàâäéèêëîïôöùûü]/i.test(name) ? `d${AP}${name}` : `de ${name}`);

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

const SIGNALS = {
  en: {
    punycode: (p) => `Some apps show it as ${q(p, "en")}.`,
    registered: (date, days) =>
      days === 0
        ? `Registered today, ${date}.`
        : `Registered on ${date}, ${plural(days, "day")} ago.`,
    mx: "It can receive email, so a reply to a message from it goes to whoever controls it.",
    password: "Its web page asks for a password.",
    brand: "Its web page uses our name or looks like our site.",
    cert: "It shows a padlock (HTTPS). A padlock does not mean a site is safe.",
    parked: "Today it shows a parked page. It can go live at any time.",
  },
  fr: {
    punycode: (p) => `Certaines applications l${AP}affichent ainsi${NB}: ${q(p, "fr")}.`,
    registered: (date, days) =>
      days === 0
        ? `Enregistrée aujourd${AP}hui, le ${date}.`
        : `Enregistrée le ${date}, il y a ${plural(days, "jour")}.`,
    mx: `Elle peut recevoir des courriels${NB}: une réponse à un message venant d${AP}elle arrive chez la personne qui la contrôle.`,
    password: "Sa page Web demande un mot de passe.",
    brand: "Sa page Web utilise notre nom ou ressemble à notre site.",
    cert: "Elle affiche un cadenas (HTTPS). Le cadenas ne veut pas dire que le site est sûr.",
    parked: `Pour l${AP}instant, elle affiche une page d${AP}attente. Elle peut devenir active à tout moment.`,
  },
};

const DEFAULT_CONTACT = { en: "your IT or security team", fr: "votre équipe TI ou sécurité" };

function actions(lang, contact) {
  const to = contact || DEFAULT_CONTACT[lang];
  if (lang === "fr")
    return [
      `Ne cliquez sur aucun lien et n${AP}ouvrez aucune pièce jointe dans les messages venant de cette adresse.`,
      `N${AP}entrez jamais votre mot de passe ni un code sur une page de cette adresse.`,
      `Ne répondez pas, ne payez rien et ne modifiez aucune coordonnée bancaire à cause d${AP}un message venant d${AP}elle. Vérifiez d${AP}abord en appelant la personne à un numéro que vous avez déjà.`,
      `Signalez tout message venant de cette adresse à ${to}, puis supprimez-le.`,
      `Si vous avez déjà cliqué sur un lien ou entré un mot de passe, avertissez ${to} tout de suite et changez votre mot de passe.`,
    ];
  return [
    "Do not click links or open attachments in messages from this address.",
    "Never type your password or a code on a page at this address.",
    "Do not reply, pay or change bank details because of a message from it. Check first by calling the person on a number you already have.",
    `Report any message from it to ${to}, then delete the message.`,
    `If you already clicked a link or typed a password, tell ${to} right away and change your password.`,
  ];
}

/** Headings and sentences around the lists. */
function labels(lang, { company, fake, preparedOn, shotDate, hasGap }) {
  if (lang === "fr")
    return {
      kicker: company ? `Avis au personnel ${deName(company)}` : "Avis au personnel",
      title: "Attention à cette fausse adresse",
      lede: `Les courriels, les liens et les pages Web de ${fake} ne proviennent pas ${company ? deName(company) : "de nous"}. Surveillez-la dans les liens et dans les adresses courriel comme nom@${fake}.`,
      real: "Notre vraie adresse",
      fake: "La fausse adresse",
      legend: `Surligné${NB}: ce qui change.${hasGap ? ` Barre rouge${NB}: il manque quelque chose.` : ""}`,
      spot: "Comment la reconnaître",
      look: "À quoi elle ressemble",
      caption: shotDate ? `Capture d${AP}écran prise le ${shotDate}` : "Capture d’écran",
      todo: "Quoi faire",
      footer: `Préparé le ${preparedOn}. ${company ? `Réservé au personnel ${deName(company)}.` : "Usage interne seulement."}`,
      print: "Imprimer",
      pdf: "Télécharger le PDF",
      other: "English",
      both: "Les deux langues",
      back: "Retour aux avis",
      missing: "il manque quelque chose ici",
    };
  return {
    kicker: company ? `${company} staff briefing` : "Staff briefing",
    title: "Watch out for this fake address",
    lede: `Emails, links and web pages from ${fake} do not come from ${company || "us"}. Watch for it in links and in email addresses such as name@${fake}.`,
    real: "Our real address",
    fake: "The fake address",
    legend: `Highlighted: what changed.${hasGap ? " Red bar: something is missing." : ""}`,
    spot: "How to spot it",
    look: "What it looks like",
    caption: shotDate ? `Screenshot taken ${shotDate}` : "Screenshot",
    todo: "What to do",
    footer: `Prepared ${preparedOn}. ${company ? `For ${company} staff only.` : "For internal use only."}`,
    print: "Print",
    pdf: "Download PDF",
    other: "Français",
    both: "Both languages",
    back: "Back to briefings",
    missing: "something is missing here",
  };
}

module.exports = { LANGS, SIGNALS, changeLine, actions, labels, q };
