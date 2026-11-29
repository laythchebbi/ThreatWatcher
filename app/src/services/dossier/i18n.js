/**
 * Dossier words in English and Quebec French. Keys and {placeholders} must match
 * between the two (tests/dossier-i18n.test.js). Plain register, no dashes.
 * Facts and their dates live in policies.js; these strings only describe them.
 */

const NB = "\u00a0"; // no-break space before French colons and inside amounts

const en = {
  title: "Domain recovery dossier",
  noticeShort: "Not legal advice",
  noticeRest:
    "This dossier sorts what Threat Watcher observed about one lookalike domain under the elements a dispute panel looks at, so that you and a lawyer can decide whether to file. It does not say a complaint would succeed, and it leaves out facts only you hold, such as your trademark rights.",
  labels: {
    facts: "What was observed",
    forum: "Where a complaint would go",
    elements: "Evidence by element",
    observed: "Observed by Threat Watcher",
    youAdd: "You still need to add",
    noEvidence: "Nothing observed for this element yet.",
    nextSteps: "Before you file",
    log: "Observation log",
    noLog: "No events recorded for this lookalike.",
    sources: "Sources",
    shownAs: "shown to users as",
    downloadPdf: "Download PDF",
    otherLang: "Version française",
    back: "Back to the domain",
    none: "none",
    unknown: "unknown",
    prepared: "Prepared {date} UTC from observations up to that time.",
    policyLine: "Text dated {date}, read on {checked}.",
    policyLineVersion: "Version {version}, dated {date}, read on {checked}.",
    policyLineUndated: "Read on {checked}.",
    fee: "{what}: {amount} (provider fee page, read {date})",
    feeEffective: "{what}: {amount} (effective {effective} per the provider, read {date})",
    providersList: "Approved providers",
    otherTests:
      "This policy's tests differ from the UDRP's. The evidence below is arranged under the UDRP's three elements; a lawyer maps it to the policy's own wording.",
    feeSource: "{provider} fee schedule",
    checked: "read {date}",
    registryNote:
      "Threat Watcher does not know the dispute policy for {tld}. Country-code registries set their own; some use the UDRP, many do not. Check the registry's site, or the WIPO list of country-code domains at {url}.",
    cctldDb: "WIPO country-code domain database",
    refsUnknown: "paragraph depends on the registry's policy",
    pageOf: "Page {n} of {total}",
    titleFor: "{title}: {name}",
  },
  facts: {
    lookalike: "Lookalike domain",
    unicode: "Shown to users as",
    own: "Your domain",
    registrar: "Registrar (RDAP)",
    registeredAt: "Registered on (RDAP)",
    firstSeenAt: "First seen by Threat Watcher",
    a: "Addresses (A)",
    mx: "Mail servers (MX)",
    ns: "Name servers",
    cert: "First TLS certificate",
    page: "Web page",
    severity: "Threat Watcher severity",
  },
  severity: { low: "Low", medium: "Medium", high: "High", critical: "Critical" },
  strength: { supports: "supports this element", context: "context" },
  elements: {
    similar: "1. Identical or confusingly similar to your mark",
    no_interest: "2. The registrant has no rights or legitimate interest",
    bad_faith: "3. Registered and used in bad faith",
  },
  elementsCdrp: {
    similar:
      "1. Confusingly similar to a mark you had rights in before the .ca name was registered",
    no_interest: "2. Some evidence that the registrant has no legitimate interest",
    bad_faith: "3. Registered in bad faith",
  },
  evidence: {
    names: "The lookalike {lookalike} imitates your domain {own}.",
    similarity_score:
      "String similarity to your domain: {score} on a 0 to 1 scale (Threat Watcher's measure, not a legal test).",
    idn_homograph:
      "It uses look-alike Unicode characters; browsers and mail clients can show it as {unicode}.",
    contains_brand: "It contains your brand label “{label}” in full.",
    login_clone: "It served a sign-in form that uses your brand. Page title: “{title}”.",
    page_copy: "Its page text was {pct}% similar to your own site's.",
    parked: "It shows a parked or for-sale page.",
    no_content: "It resolves in DNS but served no web page when fetched.",
    not_resolving: "It does not resolve in DNS at the moment.",
    registered_on: "Registered through {registrar}.",
    cert_soon: "A TLS certificate was issued {days} day(s) after registration.",
    cert_issued: "A TLS certificate was issued by {issuer}.",
    mail_ready: "It has mail servers (MX: {mx}), so it can send and receive email in your name.",
    login_clone_use:
      "The sign-in page that copies your brand is use of the name to deceive your users.",
    leak_mentions: "Named in {count} leak or criminal-forum item(s) collected by Threat Watcher.",
    classifier: "Threat Watcher's URL classifier rated it phishing (score {score}).",
  },
  gaps: {
    mark_registration:
      "Your trademark registration(s) for “{label}” or the brand it imitates: number, office, date, goods and services. Threat Watcher watches a domain name, not a trademark.",
    no_licence: "A statement that you never licensed or allowed the registrant to use your mark.",
    not_known_by:
      "A check that the registrant is not commonly known by this name and has no business under it.",
    prior_rights:
      "Proof that your rights in the mark existed before {date}, the date the lookalike was registered.",
    registration_date:
      "The lookalike's registration date (RDAP did not return one; ask the registrar or use a WHOIS record).",
    capture_evidence:
      "Dated screenshots and saved copies of the page and any phishing email. Pages change or vanish once a complaint is filed.",
  },
  warnings: {
    defensive:
      "Its registration details match your own domain's. It may be yours or a partner's. Confirm before you go further.",
    inactive:
      "It does not resolve now. Panels can still find bad faith in passive holding, but current use is easier to show.",
  },
  forumSummary: {
    gtld_legacy:
      "{tld} is a generic top-level domain that follows ICANN's UDRP. Its registry agreement has no URS clause, so the URS does not apply.",
    gtld_legacy_urs:
      "{tld} is a generic top-level domain that follows ICANN's UDRP, and its registry agreement adds the URS. The URS is faster and cheaper but only suspends the name; the UDRP can transfer it to you.",
    gtld_legacy_unchecked:
      "{tld} is a generic top-level domain that follows ICANN's UDRP. Threat Watcher has not checked whether its registry agreement adds the URS.",
    gtld_new:
      "{tld} is a generic top-level domain whose registry must offer both the UDRP and the URS. The URS is faster and cheaper but only suspends the name; the UDRP can transfer it to you.",
    cctld_ca:
      "{tld} names are governed by CIRA, which uses its own policy, the CDRP. The UDRP and the URS do not apply to {tld}.",
    cctld_policy:
      "{tld} is a country-code domain. Its registry runs its own dispute policy, named below.",
    cctld_udrp: "{tld} is a country-code domain whose registry uses the UDRP, through WIPO.",
    cctld: "{tld} is a country-code domain with its own registry policy.",
    unknown: "Threat Watcher cannot tell which dispute policy covers {tld}.",
  },
  policies: {
    udrp: {
      name: "Uniform Domain-Name Dispute-Resolution Policy (UDRP)",
      short: "UDRP",
      notes: [
        "You must prove all three elements of paragraph 4(a).",
        "Paragraph 4(b) lists four circumstances that show bad faith, among them using the name to attract users for commercial gain by confusion with your mark. Paragraph 4(c) lists the ways a registrant shows a legitimate interest.",
        "Remedy: transfer of the domain to you, or its cancellation (paragraph 4(i)).",
      ],
    },
    urs: {
      name: "Uniform Rapid Suspension System (URS)",
      short: "URS",
      notes: [
        "The same three elements, proven by clear and convincing evidence (Procedure 8.2).",
        "Your mark must be a word mark with a valid national or regional registration in current use, validated through court proceedings, or protected by statute or treaty (1.2.6.1).",
        "The complaint's free text is limited to 500 words; the registrant has 14 calendar days to respond.",
        "Remedy: suspension for the rest of the registration period, which you may extend by one year at commercial rates. No transfer and no other remedy.",
      ],
    },
    cdrp: {
      name: "CIRA Domain Name Dispute Resolution Policy (CDRP)",
      short: "CDRP",
      notes: [
        "You must meet CIRA's Canadian Presence Requirements, unless the complaint relates to a trademark registered with the Canadian Intellectual Property Office that you own (paragraph 1.4).",
        "Your rights in the mark must predate the registration of the .ca name and continue today (4.1(a)).",
        "On a balance of probabilities you show confusing similarity and registration in bad faith; for the registrant's lack of legitimate interest you need only some evidence. The registrant still wins by proving a legitimate interest.",
        "Bad faith is judged at registration only and limited to the four circumstances in paragraph 3.5.",
        "Remedy: deletion or transfer (4.3). CIRA transfers a .ca name only to a complainant that meets the Canadian Presence Requirements (4.5).",
      ],
    },
    uk_drs: {
      name: "Nominet Dispute Resolution Service (DRS)",
      short: "DRS",
      notes: ["Nominet's DRS covers .uk names. Its test asks whether the registration is abusive."],
    },
    eu_adr: {
      name: ".eu Alternative Dispute Resolution (ADR)",
      short: ".eu ADR",
      notes: ["EURid's ADR procedure covers .eu names."],
    },
    fr_afnic: {
      name: "Afnic dispute procedures (SYRELI and PARL EXPERT)",
      short: "Afnic",
      notes: ["Afnic runs two procedures for .fr names. Fees were not checked."],
    },
    us_drp: {
      name: "usTLD Dispute Resolution Policy (usDRP)",
      short: "usDRP",
      notes: ["The .us registry runs the usDRP and a separate rapid suspension policy (usRS)."],
    },
    io_drp: {
      name: ".IO Domain Name Dispute Resolution Policy",
      short: ".IO DRP",
      notes: [
        "WIPO lists it as a variation of the UDRP: bad faith in registration or in use is enough, and the courts of England are the mutual jurisdiction.",
      ],
    },
  },
  providers: {
    wipo: "WIPO Arbitration and Mediation Center",
    forum: "Forum (formerly National Arbitration Forum)",
    adndrc: "Asian Domain Name Dispute Resolution Centre (ADNDRC)",
    cac: "Czech Arbitration Court",
    ciidrc: "Canadian International Internet Dispute Resolution Centre (CIIDRC)",
    mfsd: "MFSD",
    rc: "Resolution Canada",
    aaa: "American Arbitration Association",
    afnic: "Afnic",
  },
  providerNotes: {
    feesUnchecked: "fees not checked; its site could not be reached securely on the date read",
    ukSince: "has administered DRS cases since 2026-07-07",
    syreli: "SYRELI, decided by a college of Afnic staff",
    parlExpert: "PARL EXPERT, decided by experts chosen by Afnic and WIPO",
  },
  fees: {
    udrp1to5single: "1 to 5 domains, one panelist",
    udrp1to5three: "1 to 5 domains, three panelists",
    udrp1to2single: "1 or 2 domains, one panelist",
    udrp1to2three: "1 or 2 domains, three panelists",
    urs1to14: "1 to 14 domains",
    urs1to5: "1 to 5 domains",
    urs1: "first domain (each further domain costs more)",
    cdrp1to2single: "1 or 2 domains, one panelist, filing and panel fees together, before tax",
    cdrp1to2three: "1 or 2 domains, three panelists, filing and panel fees together, before tax",
  },
  nextSteps: [
    "Report the phishing page to the registrar's and the host's abuse contacts first. Suspension for abuse is often faster than any dispute.",
    "Gather your trademark certificates and proof of use.",
    "Save dated captures of the page, its certificate and any lure emails.",
    "Pick the policy and provider above and read the provider's current rules and fees on its own site.",
    "Have a lawyer review the complaint before you file it.",
  ],
  events: {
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
};

const fr = {
  title: "Dossier de récupération de nom de domaine",
  noticeShort: "Ceci n’est pas un avis juridique",
  noticeRest: `Ce dossier classe ce que Threat Watcher a observé sur un domaine sosie selon les éléments qu’un comité administratif examine, pour que vous puissiez décider avec un avocat de déposer ou non une plainte. Il ne dit pas qu’une plainte serait accueillie et il omet les faits que vous seul détenez, comme vos droits sur la marque.`,
  labels: {
    facts: "Ce qui a été observé",
    forum: "Où déposer une plainte",
    elements: "Preuves par élément",
    observed: "Observé par Threat Watcher",
    youAdd: "À ajouter par vous",
    noEvidence: "Rien d’observé pour cet élément jusqu’ici.",
    nextSteps: "Avant de déposer",
    log: "Journal des observations",
    noLog: "Aucun événement enregistré pour ce domaine sosie.",
    sources: "Sources",
    shownAs: "affiché comme",
    downloadPdf: "Télécharger le PDF",
    otherLang: "English version",
    back: "Retour au domaine",
    none: "aucun",
    unknown: "inconnu",
    prepared: `Préparé le {date} UTC à partir des observations faites jusqu’à ce moment.`,
    policyLine: `Texte daté du {date}, consulté le {checked}.`,
    policyLineVersion: `Version {version}, datée du {date}, consultée le {checked}.`,
    policyLineUndated: `Consulté le {checked}.`,
    fee: `{what}${NB}: {amount} (grille de frais du fournisseur, consultée le {date})`,
    feeEffective: `{what}${NB}: {amount} (en vigueur le {effective} selon le fournisseur, consulté le {date})`,
    providersList: "Fournisseurs agréés",
    otherTests: `Les critères de cette politique diffèrent de ceux des principes UDRP. Les preuves ci-dessous sont classées selon les trois éléments de l’UDRP; un avocat les rattache au libellé propre à la politique.`,
    feeSource: "Grille de frais de {provider}",
    checked: "consulté le {date}",
    registryNote: `Threat Watcher ne connaît pas la politique de règlement des litiges de {tld}. Chaque registre de code de pays fixe la sienne; certains appliquent les principes UDRP, beaucoup non. Consultez le site du registre ou la liste des domaines de code de pays de l’OMPI${NB}: {url}.`,
    cctldDb: "Base de données de l’OMPI sur les domaines de code de pays",
    refsUnknown: "le paragraphe dépend de la politique du registre",
    pageOf: "Page {n} de {total}",
    titleFor: `{title}${NB}: {name}`,
  },
  facts: {
    lookalike: "Domaine sosie",
    unicode: "Affiché comme",
    own: "Votre domaine",
    registrar: "Registraire (RDAP)",
    registeredAt: "Enregistré le (RDAP)",
    firstSeenAt: "Vu pour la première fois par Threat Watcher",
    a: "Adresses (A)",
    mx: "Serveurs de courriel (MX)",
    ns: "Serveurs de noms",
    cert: "Premier certificat TLS",
    page: "Page Web",
    severity: "Gravité selon Threat Watcher",
  },
  severity: { low: "Faible", medium: "Moyenne", high: "Élevée", critical: "Critique" },
  strength: { supports: "appuie cet élément", context: "contexte" },
  elements: {
    similar: "1. Identique ou semblable au point de prêter à confusion avec votre marque",
    no_interest: "2. Le titulaire n’a aucun droit ni intérêt légitime",
    bad_faith: "3. Enregistré et utilisé de mauvaise foi",
  },
  elementsCdrp: {
    similar:
      "1. Crée de la confusion avec une marque sur laquelle vous aviez des droits avant l’enregistrement du nom en .ca",
    no_interest: "2. Une certaine preuve que le titulaire n’a aucun intérêt légitime",
    bad_faith: "3. Enregistré de mauvaise foi",
  },
  evidence: {
    names: "Le domaine sosie {lookalike} imite votre domaine {own}.",
    similarity_score: `Similarité de chaîne avec votre domaine${NB}: {score} sur une échelle de 0 à 1 (mesure de Threat Watcher, pas un critère juridique).`,
    idn_homograph:
      "Il utilise des caractères Unicode d’apparence semblable; les navigateurs et les logiciels de courriel peuvent l’afficher comme {unicode}.",
    contains_brand: `Il contient en entier l’étiquette de votre marque, «${NB}{label}${NB}».`,
    login_clone: `Il a servi un formulaire de connexion qui utilise votre marque. Titre de la page${NB}: «${NB}{title}${NB}».`,
    page_copy: `Le texte de sa page était semblable à {pct}${NB}% à celui de votre site.`,
    parked: "Il affiche une page parquée ou une offre de vente.",
    no_content: "Il se résout dans le DNS, mais n’a servi aucune page Web lors de la vérification.",
    not_resolving: "Il ne se résout pas dans le DNS pour le moment.",
    registered_on: "Enregistré auprès de {registrar}.",
    cert_soon: "Un certificat TLS a été émis {days} jour(s) après l’enregistrement.",
    cert_issued: "Un certificat TLS a été émis par {issuer}.",
    mail_ready: `Il a des serveurs de courriel (MX${NB}: {mx}); il peut donc envoyer et recevoir des courriels en votre nom.`,
    login_clone_use:
      "La page de connexion qui copie votre marque constitue une utilisation du nom pour tromper vos utilisateurs.",
    leak_mentions:
      "Nommé dans {count} élément(s) de fuite ou de forum criminel recueillis par Threat Watcher.",
    classifier: "Le classificateur d’URL de Threat Watcher l’a jugé hameçonnage (score {score}).",
  },
  gaps: {
    mark_registration: `Vos enregistrements de marque pour «${NB}{label}${NB}» ou la marque imitée${NB}: numéro, office, date, produits et services. Threat Watcher surveille un nom de domaine, pas une marque de commerce.`,
    no_licence:
      "Une déclaration selon laquelle vous n’avez jamais concédé de licence au titulaire ni autorisé l’usage de votre marque.",
    not_known_by:
      "Une vérification que le titulaire n’est pas connu sous ce nom et n’exploite aucune entreprise sous ce nom.",
    prior_rights:
      "La preuve que vos droits sur la marque existaient avant le {date}, date d’enregistrement du domaine sosie.",
    registration_date:
      "La date d’enregistrement du domaine sosie (RDAP n’en a pas fourni; demandez-la au registraire ou utilisez un relevé WHOIS).",
    capture_evidence:
      "Des captures d’écran datées et des copies de la page et de tout courriel d’hameçonnage. Les pages changent ou disparaissent une fois la plainte déposée.",
  },
  warnings: {
    defensive:
      "Ses données d’enregistrement correspondent à celles de votre domaine. Il pourrait vous appartenir ou appartenir à un partenaire. Vérifiez avant d’aller plus loin.",
    inactive:
      "Il ne se résout pas en ce moment. Un comité peut quand même conclure à la mauvaise foi en cas de détention passive, mais un usage actuel est plus facile à démontrer.",
  },
  forumSummary: {
    gtld_legacy:
      "{tld} est un domaine générique de premier niveau soumis aux principes UDRP de l’ICANN. Son contrat de registre ne contient aucune clause URS; le système URS ne s’applique donc pas.",
    gtld_legacy_urs:
      "{tld} est un domaine générique de premier niveau soumis aux principes UDRP de l’ICANN, et son contrat de registre ajoute le système URS. L’URS est plus rapide et moins coûteux, mais ne fait que suspendre le nom; l’UDRP peut vous le faire transférer.",
    gtld_legacy_unchecked:
      "{tld} est un domaine générique de premier niveau soumis aux principes UDRP de l’ICANN. Threat Watcher n’a pas vérifié si son contrat de registre ajoute le système URS.",
    gtld_new:
      "{tld} est un domaine générique de premier niveau dont le registre doit offrir les principes UDRP et le système URS. L’URS est plus rapide et moins coûteux, mais ne fait que suspendre le nom; l’UDRP peut vous le faire transférer.",
    cctld_ca:
      "Les noms en {tld} relèvent de l’ACEI, qui applique sa propre politique, la CDRP. Les principes UDRP et le système URS ne s’appliquent pas à {tld}.",
    cctld_policy:
      "{tld} est un domaine de code de pays. Son registre applique sa propre politique de règlement des litiges, indiquée ci-dessous.",
    cctld_udrp:
      "{tld} est un domaine de code de pays dont le registre applique les principes UDRP, par l’entremise de l’OMPI.",
    cctld: "{tld} est un domaine de code de pays régi par la politique de son propre registre.",
    unknown:
      "Threat Watcher ne peut pas déterminer quelle politique de règlement des litiges couvre {tld}.",
  },
  policies: {
    udrp: {
      name: "Principes directeurs régissant le règlement uniforme des litiges relatifs aux noms de domaine (UDRP)",
      short: "UDRP",
      notes: [
        "Vous devez établir les trois éléments du paragraphe 4.a).",
        "Le paragraphe 4.b) énumère quatre circonstances qui démontrent la mauvaise foi, dont l’utilisation du nom pour attirer des internautes à des fins commerciales en créant une confusion avec votre marque. Le paragraphe 4.c) énumère les façons dont le titulaire démontre un intérêt légitime.",
        `Mesure possible${NB}: transfert du domaine à votre nom ou radiation (paragraphe 4.i)).`,
      ],
    },
    urs: {
      name: "Système de suspension rapide uniforme (URS)",
      short: "URS",
      notes: [
        "Les trois mêmes éléments, établis par une preuve claire et convaincante (procédure, article 8.2).",
        "Votre marque doit être une marque verbale qui fait l’objet d’un enregistrement national ou régional valide et qui est en usage, qui a été validée par un tribunal ou qui est protégée par une loi ou un traité (1.2.6.1).",
        "Le texte libre de la plainte est limité à 500 mots; le titulaire dispose de 14 jours civils pour répondre.",
        `Mesure possible${NB}: suspension jusqu’à la fin de la période d’enregistrement, que vous pouvez prolonger d’un an au tarif commercial. Aucun transfert ni autre mesure.`,
      ],
    },
    cdrp: {
      name: "Politique de règlement des différends relatifs aux noms de domaine de l’ACEI (CDRP)",
      short: "CDRP",
      notes: [
        "Vous devez satisfaire aux exigences de présence au Canada de l’ACEI, sauf si la plainte porte sur une marque de commerce enregistrée auprès de l’Office de la propriété intellectuelle du Canada dont vous êtes propriétaire (paragraphe 1.4).",
        "Vos droits sur la marque doivent être antérieurs à l’enregistrement du nom en .ca et subsister aujourd’hui (4.1a)).",
        "Selon la prépondérance des probabilités, vous établissez la confusion et l’enregistrement de mauvaise foi; pour l’absence d’intérêt légitime du titulaire, une certaine preuve suffit. Le titulaire l’emporte quand même s’il prouve un intérêt légitime.",
        "La mauvaise foi s’apprécie au moment de l’enregistrement seulement et se limite aux quatre circonstances du paragraphe 3.5.",
        `Mesure possible${NB}: radiation ou transfert (4.3). L’ACEI ne transfère un nom en .ca qu’à un plaignant qui satisfait aux exigences de présence au Canada (4.5).`,
      ],
    },
    uk_drs: {
      name: "Service de règlement des différends de Nominet (DRS)",
      short: "DRS",
      notes: [
        "Le DRS de Nominet s’applique aux noms en .uk. Son critère porte sur le caractère abusif de l’enregistrement.",
      ],
    },
    eu_adr: {
      name: "Règlement extrajudiciaire des litiges du .eu (ADR)",
      short: ".eu ADR",
      notes: ["La procédure ADR d’EURid s’applique aux noms en .eu."],
    },
    fr_afnic: {
      name: "Procédures de l’Afnic (SYRELI et PARL EXPERT)",
      short: "Afnic",
      notes: [
        "L’Afnic offre deux procédures pour les noms en .fr. Les frais n’ont pas été vérifiés.",
      ],
    },
    us_drp: {
      name: "Politique de règlement des litiges du usTLD (usDRP)",
      short: "usDRP",
      notes: [
        "Le registre du .us applique l’usDRP et une politique distincte de suspension rapide (usRS).",
      ],
    },
    io_drp: {
      name: "Politique de règlement des litiges relatifs aux noms de domaine .IO",
      short: ".IO DRP",
      notes: [
        `L’OMPI la présente comme une variante des principes UDRP${NB}: la mauvaise foi lors de l’enregistrement ou de l’usage suffit, et les tribunaux d’Angleterre sont le for commun.`,
      ],
    },
  },
  providers: {
    wipo: "Centre d’arbitrage et de médiation de l’OMPI",
    forum: "Forum (anciennement National Arbitration Forum)",
    adndrc: "Asian Domain Name Dispute Resolution Centre (ADNDRC)",
    cac: "Cour d’arbitrage tchèque",
    ciidrc: "Centre canadien international de règlement des différends sur Internet (CIIDRC)",
    mfsd: "MFSD",
    rc: "Resolution Canada",
    aaa: "American Arbitration Association",
    afnic: "Afnic",
  },
  providerNotes: {
    feesUnchecked:
      "frais non vérifiés; son site n’était pas joignable de façon sécurisée à la date de consultation",
    ukSince: "administre les dossiers du DRS depuis le 2026-07-07",
    syreli: "SYRELI, décision d’un collège de membres du personnel de l’Afnic",
    parlExpert: "PARL EXPERT, décision d’experts choisis par l’Afnic et l’OMPI",
  },
  fees: {
    udrp1to5single: "1 à 5 domaines, un membre",
    udrp1to5three: "1 à 5 domaines, trois membres",
    udrp1to2single: "1 ou 2 domaines, un membre",
    udrp1to2three: "1 ou 2 domaines, trois membres",
    urs1to14: "1 à 14 domaines",
    urs1to5: "1 à 5 domaines",
    urs1: "premier domaine (chaque domaine additionnel coûte plus)",
    cdrp1to2single: "1 ou 2 domaines, un membre, frais de dépôt et de comité compris, avant taxes",
    cdrp1to2three:
      "1 ou 2 domaines, trois membres, frais de dépôt et de comité compris, avant taxes",
  },
  nextSteps: [
    "Signalez d’abord la page d’hameçonnage aux contacts d’abus du registraire et de l’hébergeur. Une suspension pour abus est souvent plus rapide que toute procédure.",
    "Rassemblez vos certificats d’enregistrement de marque et vos preuves d’usage.",
    "Conservez des captures datées de la page, de son certificat et des courriels leurres.",
    "Choisissez la politique et le fournisseur ci-dessus, puis lisez les règles et les frais en vigueur sur le site du fournisseur.",
    "Faites relire la plainte par un avocat avant de la déposer.",
  ],
  events: {
    new_lookalike: "Domaine sosie enregistré",
    dns_live: "Se résout maintenant dans le DNS",
    mx_live: "Peut recevoir du courriel (MX)",
    infra_changed: "Infrastructure modifiée",
    gone: "Ne se résout plus",
    cert_issued: "Certificat TLS émis",
    page_live: "Page Web en ligne",
    page_mimics_login: "Copie de page de connexion en ligne",
    posture_weak: "La posture courriel de votre domaine est faible",
    leak_mention: "Mentionné dans une fuite",
  },
};

const STRINGS = { en, fr };

const strings = (lang) => STRINGS[lang === "fr" ? "fr" : "en"];

/** "{x}" placeholders from vars; unknown ones stay visible so a test can catch them. */
function fill(template, vars = {}) {
  return String(template).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

/** "USD 1,500" in English; "1 500 $ US" in Quebec French. */
function money(lang, amount, currency) {
  if (lang === "fr") {
    const n = amount.toLocaleString("en-US").replace(/,/g, NB);
    const unit = { USD: `$${NB}US`, CAD: `$${NB}CA`, EUR: "\u20ac" }[currency] || currency;
    return `${n}${NB}${unit}`;
  }
  return `${currency} ${amount.toLocaleString("en-US")}`;
}

module.exports = { STRINGS, strings, fill, money };
