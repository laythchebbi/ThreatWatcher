/**
 * The plain-text summaries that open an evidence package, in English and in French
 * (Quebec spelling). Facts only, dated in UTC; no wording that claims more than was seen.
 */

const utc = (d) => (d ? `${new Date(d).toISOString().slice(0, 19).replace("T", " ")} UTC` : null);
const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : null);
const list = (v) => (v && v.length ? v.join(", ") : null);

const PURPOSE = {
  en: {
    "summary.en.txt": "this summary",
    "summary.fr.txt": "this summary in French",
    "capture/page.warc": "the HTTP exchanges as received (WARC 1.1, every redirect)",
    "capture/page-view.html": "a static copy of the page that runs nothing and loads nothing",
    "capture/page-text.txt": "the page title and visible text",
    "records/capture.json": "the redirect chain: addresses, status codes, times",
    "records/dns.json": "DNS records at capture time",
    "records/rdap.json": "the registration data (RDAP) as returned",
    "records/certificates.json": "the TLS certificate chain seen, and the certificate log record",
    "records/sighting.json": "Threat Watcher's history of this domain",
    "records/custody-at-capture.txt": "the custody log as it stood when the files were recorded",
  },
  fr: {
    "summary.en.txt": "ce résumé en anglais",
    "summary.fr.txt": "ce résumé",
    "capture/page.warc": "les échanges HTTP tels que reçus (WARC 1.1, chaque redirection)",
    "capture/page-view.html": "une copie statique de la page, qui n'exécute et ne charge rien",
    "capture/page-text.txt": "le titre et le texte visible de la page",
    "records/capture.json": "la chaîne de redirections : adresses, codes de statut, heures",
    "records/dns.json": "les enregistrements DNS au moment de la capture",
    "records/rdap.json": "les données d'enregistrement (RDAP) telles que reçues",
    "records/certificates.json":
      "la chaîne de certificats TLS vue et l'entrée du journal de certificats",
    "records/sighting.json": "l'historique de ce domaine dans Threat Watcher",
    "records/custody-at-capture.txt":
      "le journal de garde tel qu'il était à l'enregistrement des fichiers",
  },
};

const T = {
  en: {
    title: "EVIDENCE PACKAGE",
    caseLine: (f) => `Case ${f.caseLabel}, protected domain ${f.protectedDomain}`,
    captured: (f) =>
      `Captured ${utc(f.capturedAt)} by Threat Watcher at the request of ${f.requestedBy}.`,
    observed: "1. What was observed",
    domain: (f) =>
      `Lookalike domain: ${f.lookalike}${f.unicode ? ` (displayed as ${f.unicode})` : ""}`,
    a: "IPv4 addresses (A)",
    aaaa: "IPv6 addresses (AAAA)",
    mx: "Mail servers (MX)",
    ns: "Name servers (NS)",
    none: "none",
    registrar: (r) =>
      `Registrar: ${r.registrar || "not stated"}${r.registeredAt ? `, registered ${day(r.registeredAt)}` : ""}`,
    abuse: (r) => `Registrar abuse contact: ${r.abuseEmail}`,
    rdapMissing: (r) => `Registration data (RDAP) could not be read: ${r.error}.`,
    page: (f) =>
      `Web page: ${f.finalUrl} answered HTTP ${f.finalStatus}${f.title ? `, title "${f.title}"` : ""}.`,
    hops: "Requests made, in order:",
    hop: (h, i) => `  ${i + 1}. ${h.url} from ${h.ip}: HTTP ${h.status}`,
    noPage: (f) => `Web page: no answer (${f.captureError}).`,
    stopped: (f) => `The capture stopped before a final page: ${f.captureError}.`,
    password: (f) => `The page contains a password field: ${f.hasPasswordForm ? "yes" : "no"}.`,
    brand: (f) => `The page names the protected brand: ${f.brandTermFound ? "yes" : "no"}.`,
    tls: (t) =>
      `TLS certificate: issued to ${t.subject || "unknown"} by ${t.issuer || "unknown"}, valid ${day(t.validFrom)} to ${day(t.validTo)}. ` +
      (t.authorized
        ? "The chain validates against the public root store Threat Watcher uses (revocation not checked)."
        : `The chain does not validate against the public root store Threat Watcher uses (${t.authorizationError || "unknown reason"}).`),
    history: (f) =>
      `Threat Watcher first saw this domain on ${day(f.firstSeenAt)} and rates it ${f.severity}.`,
    contents: "2. Contents",
    tsFiles:
      "timestamps/: RFC 3161 tokens over manifest-sha256.txt, with the certificates each carries",
    manifestFile: "manifest-sha256.txt: SHA-256 of every file listed above",
    custodyFile: "custody-log.txt: who did what and when, from the request to each download",
    verify: "3. How to check this package",
    verifyFiles:
      "Files: in this folder run `sha256sum -c manifest-sha256.txt` (Linux) or `shasum -a 256 -c manifest-sha256.txt` (macOS). Every line must end in OK.",
    verifyTime: (urls) =>
      `Time: the tokens in timestamps/ were requested from ${list(urls)}. ` +
      "`openssl ts -reply -in timestamps/NAME.tsr -text` shows the time. " +
      "`openssl ts -verify -data manifest-sha256.txt -in timestamps/NAME.tsr -CAfile ROOT.pem -untrusted timestamps/NAME-certs.pem` checks it against the authority's root certificate " +
      "(FreeTSA publishes its root at https://freetsa.org/files/cacert.pem). custody-log.txt records which tokens were obtained.",
    noTsa:
      "Time: no timestamp authority was configured, so timestamps/ is empty. The custody log still dates each step.",
    verifyCustody:
      "Custody: each line of custody-log.txt carries the SHA-256 of the line before it; the rule is at the top of the file. Its lines up to the recording of the files are also in records/custody-at-capture.txt, which the manifest and the timestamp cover. Later lines (seal, timestamps, downloads) are kept by Threat Watcher: the chain shows a changed or missing line in the middle, but it cannot show that lines were cut from the end.",
    verifyReplay:
      "Viewing: open capture/page.warc in a WARC viewer such as ReplayWeb.page (it works offline) to see the page as received. capture/page-view.html is safe to open in a browser.",
    limits: "4. Limits",
    limitList: [
      "No screenshot is included. The page was recorded as data and not rendered, so attacker code never ran on the capture server.",
      "Only the main document and its redirects were captured, not its images, styles or scripts.",
      "A site can show different content by visitor address, country, device or time. This capture shows what one request from the Threat Watcher server received.",
      "DNS answers came from the capture server's resolver. Registration data is as the registry or registrar published it.",
    ],
    disclaimer: "This package records what was observed. It is not legal advice.",
  },
  fr: {
    title: "DOSSIER DE PREUVE",
    caseLine: (f) => `Dossier ${f.caseLabel}, domaine protégé ${f.protectedDomain}`,
    captured: (f) =>
      `Capturé le ${utc(f.capturedAt)} par Threat Watcher à la demande de ${f.requestedBy}.`,
    observed: "1. Ce qui a été observé",
    domain: (f) =>
      `Domaine semblable : ${f.lookalike}${f.unicode ? ` (affiché comme ${f.unicode})` : ""}`,
    a: "Adresses IPv4 (A)",
    aaaa: "Adresses IPv6 (AAAA)",
    mx: "Serveurs de courriel (MX)",
    ns: "Serveurs de noms (NS)",
    none: "aucune",
    registrar: (r) =>
      `Registraire : ${r.registrar || "non indiqué"}${r.registeredAt ? `, enregistré le ${day(r.registeredAt)}` : ""}`,
    abuse: (r) => `Contact abus du registraire : ${r.abuseEmail}`,
    rdapMissing: (r) => `Les données d'enregistrement (RDAP) n'ont pas pu être lues : ${r.error}.`,
    page: (f) =>
      `Page Web : ${f.finalUrl} a répondu HTTP ${f.finalStatus}${f.title ? `, titre «\u00a0${f.title}\u00a0»` : ""}.`,
    hops: "Requêtes faites, dans l'ordre :",
    hop: (h, i) => `  ${i + 1}. ${h.url} depuis ${h.ip} : HTTP ${h.status}`,
    noPage: (f) => `Page Web : aucune réponse (${f.captureError}).`,
    stopped: (f) => `La capture s'est arrêtée avant une page finale : ${f.captureError}.`,
    password: (f) =>
      `La page contient un champ de mot de passe : ${f.hasPasswordForm ? "oui" : "non"}.`,
    brand: (f) => `La page nomme la marque protégée : ${f.brandTermFound ? "oui" : "non"}.`,
    tls: (t) =>
      `Certificat TLS : émis pour ${t.subject || "inconnu"} par ${t.issuer || "inconnu"}, valide du ${day(t.validFrom)} au ${day(t.validTo)}. ` +
      (t.authorized
        ? "La chaîne est validée par le magasin de racines publiques qu'utilise Threat Watcher (révocation non vérifiée)."
        : `La chaîne n'est pas validée par le magasin de racines publiques qu'utilise Threat Watcher (${t.authorizationError || "raison inconnue"}).`),
    history: (f) =>
      `Threat Watcher a vu ce domaine pour la première fois le ${day(f.firstSeenAt)} et lui attribue la gravité ${f.severityFr}.`,
    contents: "2. Contenu",
    tsFiles:
      "timestamps/ : jetons RFC 3161 sur manifest-sha256.txt, avec les certificats que chacun contient",
    manifestFile: "manifest-sha256.txt : l'empreinte SHA-256 de chaque fichier ci-dessus",
    custodyFile:
      "custody-log.txt : qui a fait quoi et quand, de la demande à chaque téléchargement",
    verify: "3. Comment vérifier ce dossier",
    verifyFiles:
      "Fichiers : dans ce dossier, lancez `sha256sum -c manifest-sha256.txt` (Linux) ou `shasum -a 256 -c manifest-sha256.txt` (macOS). Chaque ligne doit finir par OK.",
    verifyTime: (urls) =>
      `Heure : les jetons de timestamps/ ont été demandés à ${list(urls)}. ` +
      "`openssl ts -reply -in timestamps/NOM.tsr -text` affiche l'heure. " +
      "`openssl ts -verify -data manifest-sha256.txt -in timestamps/NOM.tsr -CAfile RACINE.pem -untrusted timestamps/NOM-certs.pem` la vérifie avec le certificat racine de l'autorité " +
      "(FreeTSA publie sa racine à https://freetsa.org/files/cacert.pem). custody-log.txt indique quels jetons ont été obtenus.",
    noTsa:
      "Heure : aucune autorité d'horodatage n'était configurée, donc timestamps/ est vide. Le journal de garde date quand même chaque étape.",
    verifyCustody:
      "Garde : chaque ligne de custody-log.txt contient l'empreinte SHA-256 de la ligne précédente; la règle est en tête du fichier. Ses lignes jusqu'à l'enregistrement des fichiers sont aussi dans records/custody-at-capture.txt, couvert par le manifeste et l'horodatage. Les lignes suivantes (scellement, horodatages, téléchargements) sont conservées par Threat Watcher : la chaîne révèle une ligne modifiée ou retirée au milieu, mais elle ne peut pas montrer que des lignes ont été coupées à la fin.",
    verifyReplay:
      "Consultation : ouvrez capture/page.warc dans un lecteur WARC comme ReplayWeb.page (il fonctionne hors ligne) pour voir la page telle que reçue. capture/page-view.html peut être ouvert sans risque dans un navigateur.",
    limits: "4. Limites",
    limitList: [
      "Aucune capture d'écran n'est incluse. La page a été enregistrée comme données, sans être affichée, donc le code de l'attaquant ne s'est jamais exécuté sur le serveur de capture.",
      "Seuls le document principal et ses redirections ont été capturés, pas ses images, styles ou scripts.",
      "Un site peut montrer un contenu différent selon l'adresse, le pays, l'appareil ou l'heure du visiteur. Cette capture montre ce qu'une requête du serveur Threat Watcher a reçu.",
      "Les réponses DNS viennent du résolveur du serveur de capture. Les données d'enregistrement sont celles publiées par le registre ou le registraire.",
    ],
    disclaimer: "Ce dossier consigne ce qui a été observé. Il ne constitue pas un avis juridique.",
  },
};

const SEVERITY_FR = { low: "faible", medium: "moyenne", high: "élevée", critical: "critique" };

/**
 * @param {any} f facts gathered by the package builder
 * @param {"en"|"fr"} lang
 */
function renderSummary(f, lang) {
  const t = T[lang];
  const facts = { ...f, severityFr: SEVERITY_FR[f.severity] || f.severity };
  const sep = lang === "fr" ? " : " : ": ";
  const lines = [`${t.title}${sep}${f.lookalike}`];
  lines.push(t.caseLine(facts), t.captured(facts), "", t.observed, t.domain(facts));
  const dns = f.dns || {};
  const mx = (dns.MX || []).map((m) =>
    typeof m === "string" ? m : `${m.exchange} (${m.priority})`
  );
  lines.push(`${t.a}${sep}${list(dns.A) || t.none}`, `${t.aaaa}${sep}${list(dns.AAAA) || t.none}`);
  lines.push(`${t.mx}${sep}${list(mx) || t.none}`, `${t.ns}${sep}${list(dns.NS) || t.none}`);
  if (f.rdap && !f.rdap.error) {
    lines.push(t.registrar(f.rdap));
    if (f.rdap.abuseEmail) lines.push(t.abuse(f.rdap));
  } else if (f.rdap) lines.push(t.rdapMissing(f.rdap));
  const hops = f.hops || [];
  if (f.finalUrl) {
    lines.push(t.page(facts), t.hops, ...hops.map(t.hop));
    lines.push(t.password(facts), t.brand(facts));
  } else if (hops.length) lines.push(t.stopped(facts), t.hops, ...hops.map(t.hop));
  else lines.push(t.noPage(facts));
  if (f.tls) lines.push(t.tls(f.tls));
  if (f.firstSeenAt) lines.push(t.history(facts));
  lines.push("", t.contents);
  for (const name of f.files || [])
    lines.push(PURPOSE[lang][name] ? `${name}${sep}${PURPOSE[lang][name]}` : name);
  lines.push(t.manifestFile, t.tsFiles, t.custodyFile, "", t.verify, t.verifyFiles);
  lines.push(f.tsaUrls && f.tsaUrls.length ? t.verifyTime(f.tsaUrls) : t.noTsa);
  lines.push(t.verifyCustody, t.verifyReplay, "", t.limits, ...t.limitList.map((l) => `- ${l}`));
  lines.push("", t.disclaimer);
  return `${lines.join("\n").replace(/ :(?= |$)/gm, lang === "fr" ? "\u00a0:" : " :")}\n`;
}

module.exports = { renderSummary };
