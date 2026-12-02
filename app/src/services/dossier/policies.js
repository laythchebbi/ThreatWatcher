/**
 * Dispute policies, providers and fees, read from primary sources on CHECKED_ON
 * (ICANN, the providers' own fee pages, CIRA, the ccTLD registries). Every fee keeps
 * the date it was read and, where the page states one, its effective date. Refresh
 * this file and the facts table in
 * docs/superpowers/specs/2026-11-29-recovery-dossier-design.md together.
 * Words live in i18n.js.
 */

const CHECKED_ON = "2026-11-29";

const CCTLD_DB_URL = "https://www.wipo.int/amc/en/domains/cctld_db/";

/** Generic TLDs delegated before the 2012 round. All follow the UDRP. */
const LEGACY_GTLDS = [
  "com",
  "net",
  "org",
  "info",
  "biz",
  "name",
  "pro",
  "aero",
  "asia",
  "cat",
  "coop",
  "jobs",
  "mobi",
  "museum",
  "tel",
  "travel",
  "xxx",
  "post",
];

/**
 * Legacy gTLDs whose registry agreement has a URS clause (agreements read on CHECKED_ON:
 * .org, .info, .biz, .asia 2019-06-30; .mobi 2017-03-30; .pro 2015-10-01; .cat 2015-10-08;
 * .tel 2016-12-01; .travel 2015-10-09; .jobs 2015-02-20).
 */
const LEGACY_WITH_URS = [
  "org",
  "info",
  "biz",
  "asia",
  "cat",
  "jobs",
  "mobi",
  "pro",
  "tel",
  "travel",
];

/** Legacy gTLDs whose agreements were read and have no URS clause (.com 2024-12-01, .net 2023-07-01). */
const LEGACY_WITHOUT_URS = ["com", "net"];

/** Not open to the public; a lookalike there is not a registrant dispute. */
const RESTRICTED_GTLDS = ["edu", "gov", "mil", "int", "arpa"];

const POLICIES = {
  udrp: {
    url: "https://www.icann.org/resources/pages/policy-2024-02-21-en",
    dated: "2024-02-21",
    refs: { similar: "4(a)(i)", no_interest: "4(a)(ii), 4(c)", bad_faith: "4(a)(iii), 4(b)" },
    providersUrl: "https://www.icann.org/resources/pages/providers-6d-2012-02-25-en",
    providers: [
      {
        id: "wipo",
        url: "https://www.wipo.int/amc/en/domains/",
        fees: [
          {
            what: "udrp1to5single",
            amount: 1500,
            currency: "USD",
            asOf: CHECKED_ON,
            effective: "2002-12-01",
            source: "https://www.wipo.int/amc/en/domains/fees/",
          },
          {
            what: "udrp1to5three",
            amount: 4000,
            currency: "USD",
            asOf: CHECKED_ON,
            effective: "2002-12-01",
            source: "https://www.wipo.int/amc/en/domains/fees/",
          },
        ],
      },
      {
        id: "forum",
        url: "https://www.adrforum.com/",
        fees: [
          {
            what: "udrp1to2single",
            amount: 1330,
            currency: "USD",
            asOf: CHECKED_ON,
            source:
              "https://www.adrforum.com/assets/resources/domain/udrp/UDRP%20Fee%20Schedule%20Final.pdf",
          },
          {
            what: "udrp1to2three",
            amount: 2660,
            currency: "USD",
            asOf: CHECKED_ON,
            source:
              "https://www.adrforum.com/assets/resources/domain/udrp/UDRP%20Fee%20Schedule%20Final.pdf",
          },
        ],
      },
      { id: "ciidrc", url: "https://ciidrc.org/" },
      { id: "cac", url: "https://udrp.adr.eu/" },
      { id: "adndrc", url: "https://www.adndrc.org/" },
    ],
  },
  urs: {
    url: "https://newgtlds.icann.org/sites/default/files/procedure-21feb24-en.pdf",
    dated: "2024-02-21",
    refs: { similar: "1.2.6.1", no_interest: "1.2.6.2", bad_faith: "1.2.6.3" },
    providersUrl: "https://www.icann.org/resources/pages/urs-2014-01-09-en",
    providers: [
      {
        id: "forum",
        url: "https://www.adrforum.com/",
        fees: [
          {
            what: "urs1to14",
            amount: 375,
            currency: "USD",
            asOf: CHECKED_ON,
            source:
              "https://www.adrforum.com/assets/resources/domain/urs/URS%20Fee%20Schedule%20Final.pdf",
          },
        ],
      },
      {
        id: "adndrc",
        url: "https://www.adndrc.org/urs",
        fees: [
          {
            what: "urs1to5",
            amount: 360,
            currency: "USD",
            asOf: CHECKED_ON,
            source: "https://www.adndrc.org/urs",
          },
        ],
      },
      {
        id: "mfsd",
        url: "https://urs.mfsd.it/",
        fees: [
          {
            what: "urs1",
            amount: 550,
            currency: "EUR",
            asOf: CHECKED_ON,
            effective: "2024-01-15",
            source: "https://urs.mfsd.it/urs-fees",
          },
        ],
      },
    ],
  },
  cdrp: {
    url: "https://www.cira.ca/en/resources/documents/domains/cira-domain-name-dispute-resolution-policy/",
    version: "1.3",
    dated: "2011-08-22",
    refs: { similar: "4.1(a), 3.3", no_interest: "4.1(c), 3.4", bad_faith: "4.1(b), 3.5" },
    providersUrl: "https://www.cira.ca/en/legal-policy-and-compliance/cdrp-process/",
    providers: [
      {
        id: "ciidrc",
        url: "https://ciidrc.org/",
        fees: [
          {
            what: "cdrp1to2single",
            amount: 3350,
            currency: "CAD",
            asOf: CHECKED_ON,
            effective: "2026-09-01",
            source: "https://ciidrc.org/cdrp-process-graphic/cdrp-fee-schedule/",
          },
          {
            what: "cdrp1to2three",
            amount: 4500,
            currency: "CAD",
            asOf: CHECKED_ON,
            effective: "2026-09-01",
            source: "https://ciidrc.org/cdrp-process-graphic/cdrp-fee-schedule/",
          },
        ],
      },
      {
        id: "rc",
        url: "https://www.cira.ca/en/legal-policy-and-compliance/cdrp-process/",
        note: "feesUnchecked",
      },
    ],
  },
  // Country codes whose registry policy was confirmed on CHECKED_ON. Their elements differ
  // from the UDRP, so the dossier names the forum but gives no paragraph numbers.
  uk_drs: {
    url: "https://nominet.uk/wp-content/uploads/2025/03/DRS_Policy.pdf",
    refs: {},
    providersUrl: "https://nominet.uk/service-update-dispute-resolution-service/",
    providers: [{ id: "wipo", url: "https://www.wipo.int/amc/en/domains/", note: "ukSince" }],
  },
  eu_adr: {
    url: "https://eurid.eu/en/manage-your-eu/domain-name-disputes/",
    refs: {},
    providersUrl: "https://eurid.eu/en/manage-your-eu/domain-name-disputes/",
    providers: [
      { id: "cac", url: "https://eu.adr.eu/" },
      { id: "wipo", url: "https://www.wipo.int/amc/en/domains/" },
    ],
  },
  fr_afnic: {
    url: "https://www.afnic.fr/en/domain-names-and-support/resolve-a-dispute/adr-alternative-dispute-resolution/",
    refs: {},
    providersUrl:
      "https://www.afnic.fr/en/domain-names-and-support/resolve-a-dispute/adr-alternative-dispute-resolution/",
    providers: [
      { id: "afnic", url: "https://www.afnic.fr/", note: "syreli" },
      { id: "wipo", url: "https://www.wipo.int/amc/en/domains/", note: "parlExpert" },
    ],
  },
  us_drp: {
    url: "https://www.about.us/policies",
    refs: {},
    providersUrl: "https://www.about.us/policies/dispute-providers",
    providers: [
      { id: "aaa", url: "https://www.adr.org/" },
      { id: "forum", url: "https://www.adrforum.com/" },
    ],
  },
  io_drp: {
    url: "https://www.wipo.int/amc/en/domains/cctld/io/",
    refs: {},
    providersUrl: "https://www.wipo.int/amc/en/domains/cctld/io/",
    providers: [{ id: "wipo", url: "https://www.wipo.int/amc/en/domains/" }],
  },
};

/** Country codes with a confirmed policy. .co uses the UDRP itself (WIPO's .co page). */
const CCTLD_POLICIES = {
  uk: "uk_drs",
  eu: "eu_adr",
  fr: "fr_afnic",
  us: "us_drp",
  io: "io_drp",
  co: "udrp",
};

module.exports = {
  CHECKED_ON,
  CCTLD_DB_URL,
  LEGACY_GTLDS,
  LEGACY_WITH_URS,
  LEGACY_WITHOUT_URS,
  RESTRICTED_GTLDS,
  POLICIES,
  CCTLD_POLICIES,
};
