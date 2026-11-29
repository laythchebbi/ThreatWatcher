// Text of the public check page, English and Quebec French. {name} is the customer's display
// name and {subject} what we checked; both are escaped by the view, never here.

const en = {
  htmlTitle: "Is this really {name}?",
  title: "Is this really {name}?",
  lede: "Got a link, an email or a call that says it comes from {name}? Paste the web address, the email address or the phone number here to check it.",
  label: "Link, email address or phone number",
  placeholder: "https://… or name@example.com or +1 514 555 0100",
  submit: "Check",
  checked: "Checked: {subject}",
  oursHead: "This is us",
  oursUrl: "{subject} belongs to {name}.",
  oursUrlCaution:
    "A link can still hide a different address than the one shown. If in doubt, type our address yourself.",
  oursEmail: "This address is on {subject}, a domain that belongs to {name}.",
  oursEmailCaution:
    "Sender names and addresses can be faked. If the message asks for money, a password or new payment details, call us on a number you already know.",
  oursPhone: "This number belongs to {name}.",
  oursPhoneCaution:
    "Callers can fake the number they show. If in doubt, hang up and call us back on this number.",
  impostorHead: "Known impostor",
  impostorBody:
    "We have confirmed that {subject} is not {name}. Do not click, reply or pay. Report it below so we can act on it.",
  unknownHead: "Not recognised, be careful",
  unknownBody:
    "{subject} is not one of {name}'s addresses. That does not prove it is a fraud, but do not enter a password or payment details, and contact us through a channel you already trust.",
  errInvalid:
    "We could not read this. Paste a full link, an email address or a phone number with at least 7 digits.",
  errIp:
    "This link goes to an IP address, not a domain name, so we cannot check it. Treat it with care and do not enter any details.",
  errLimited: "Too many checks in a short time. Try again in a few minutes.",
  reportHead: "Report it to {name}",
  reportHelp:
    "Tell us what happened if you like. Your email address is optional and only used to reply to you.",
  noteLabel: "What happened (optional)",
  contactLabel: "Your email address (optional)",
  reportSubmit: "Send report",
  thanks: "Thank you. Your report went to {name}.",
  errExpired: "This form has expired. Check the address again, then report it.",
  errReport: "We could not take this report. Check the address again, then report it.",
  errContact: "That email address is not valid.",
  errNote: "Keep the note to 1000 characters.",
  errOrigin: "This report did not come from this page.",
  footer: "Checks are not stored. A report goes to {name}. Check service by Threat Watcher.",
  otherLang: "Français",
  notFoundTitle: "Page not found",
  notFoundBody: "This check page does not exist or is no longer active.",
};

/** @type {typeof en} */
const fr = {
  htmlTitle: "Est-ce vraiment {name}?",
  title: "Est-ce vraiment {name}?",
  lede: "Vous avez reçu un lien, un courriel ou un appel qui dit venir de {name}? Collez ici l'adresse du site, l'adresse courriel ou le numéro de téléphone pour le vérifier.",
  label: "Lien, adresse courriel ou numéro de téléphone",
  placeholder: "https://… ou nom@exemple.com ou +1 514 555 0100",
  submit: "Vérifier",
  checked: "Vérifié : {subject}",
  oursHead: "C'est bien nous",
  oursUrl: "{subject} appartient à {name}.",
  oursUrlCaution:
    "Un lien peut quand même cacher une autre adresse que celle affichée. En cas de doute, tapez notre adresse vous-même.",
  oursEmail: "Cette adresse est sur {subject}, un domaine qui appartient à {name}.",
  oursEmailCaution:
    "Le nom et l'adresse d'un expéditeur peuvent être falsifiés. Si le message demande de l'argent, un mot de passe ou de nouvelles coordonnées de paiement, appelez-nous à un numéro que vous connaissez déjà.",
  oursPhone: "Ce numéro appartient à {name}.",
  oursPhoneCaution:
    "Un appelant peut afficher un faux numéro. En cas de doute, raccrochez et rappelez-nous à ce numéro.",
  impostorHead: "Imposteur connu",
  impostorBody:
    "Nous avons confirmé que {subject} n'est pas {name}. Ne cliquez pas, ne répondez pas et ne payez rien. Signalez-le ci-dessous pour que nous puissions agir.",
  unknownHead: "Non reconnu, soyez prudent",
  unknownBody:
    "{subject} ne fait pas partie des adresses de {name}. Cela ne prouve pas qu'il s'agit d'une fraude, mais n'entrez ni mot de passe ni renseignements de paiement, et joignez-nous par un moyen auquel vous faites déjà confiance.",
  errInvalid:
    "Nous n'avons pas pu lire ceci. Collez un lien complet, une adresse courriel ou un numéro de téléphone d'au moins 7 chiffres.",
  errIp:
    "Ce lien mène à une adresse IP et non à un nom de domaine, nous ne pouvons donc pas le vérifier. Soyez prudent et n'entrez aucun renseignement.",
  errLimited: "Trop de vérifications en peu de temps. Réessayez dans quelques minutes.",
  reportHead: "Signalez-le à {name}",
  reportHelp:
    "Dites-nous ce qui s'est passé si vous le voulez. Votre adresse courriel est facultative et sert seulement à vous répondre.",
  noteLabel: "Ce qui s'est passé (facultatif)",
  contactLabel: "Votre adresse courriel (facultatif)",
  reportSubmit: "Envoyer le signalement",
  thanks: "Merci. Votre signalement a été transmis à {name}.",
  errExpired: "Ce formulaire a expiré. Vérifiez l'adresse de nouveau, puis signalez-la.",
  errReport:
    "Nous n'avons pas pu prendre ce signalement. Vérifiez l'adresse de nouveau, puis signalez-la.",
  errContact: "Cette adresse courriel n'est pas valide.",
  errNote: "La note doit compter au plus 1000 caractères.",
  errOrigin: "Ce signalement ne vient pas de cette page.",
  footer:
    "Les vérifications ne sont pas conservées. Un signalement est transmis à {name}. Service de vérification par Threat Watcher.",
  otherLang: "English",
  notFoundTitle: "Page introuvable",
  notFoundBody: "Cette page de vérification n'existe pas ou n'est plus active.",
};

const STRINGS = { en, fr };

/**
 * A translator for one language: t("key", { name, subject }).
 * @param {"en"|"fr"} lang
 */
function translator(lang) {
  const table = STRINGS[lang] || en;
  /** @param {keyof typeof en} key @param {Record<string, string>} [vars] */
  return function t(key, vars = {}) {
    return table[key].replace(/\{(\w+)\}/g, (_, k) => (k in vars ? vars[k] : `{${k}}`));
  };
}

module.exports = { STRINGS, translator };
