/**
 * Second-level suffixes under which a registration takes three labels. A subset of the
 * public suffix list, kept here so the integrity watch adds no dependency. A suffix
 * missing from it gives a base such as "com.pe", which has NS records and therefore reads
 * "unknown" in checkRegistrable, never "free".
 */
const SECOND_LEVEL = new Set([
  ...["co", "org", "ac", "gov", "me", "ltd", "plc", "net", "sch", "nhs"].map((s) => `${s}.uk`),
  ...["com", "net", "org", "edu", "gov", "asn", "id"].map((s) => `${s}.au`),
  ...["co", "org", "net", "ac", "govt", "geek", "school"].map((s) => `${s}.nz`),
  ...["co", "ne", "or", "ac", "go", "gr", "ed"].map((s) => `${s}.jp`),
  ...["co", "or", "ne", "ac", "go", "re"].map((s) => `${s}.kr`),
  ...["co", "org", "net", "gov", "ac", "web"].map((s) => `${s}.za`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.br`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.mx`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.ar`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.tr`),
  ...["com", "net", "org", "gov", "edu", "ac"].map((s) => `${s}.cn`),
  ...["com", "net", "org", "gov", "edu", "idv"].map((s) => `${s}.tw`),
  ...["com", "net", "org", "gov", "edu", "idv"].map((s) => `${s}.hk`),
  ...["co", "net", "org", "gen", "firm", "ind", "ac", "gov"].map((s) => `${s}.in`),
  ...["co", "org", "net", "ac", "gov", "muni"].map((s) => `${s}.il`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.sg`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.my`),
  ...["com", "net", "org", "gov", "edu"].map((s) => `${s}.tn`),
  ...["ab", "bc", "mb", "nb", "nf", "nl", "ns", "nt", "nu", "on", "pe", "qc", "sk", "yk"].map(
    (s) => `${s}.ca`
  ),
]);

/**
 * The name anyone would register to own `host`: "mail.acme.co.uk" → "acme.co.uk".
 * @param {string} host
 * @returns {string | null} null for single labels and bare suffixes
 */
function registrableBase(host) {
  const labels = String(host || "")
    .toLowerCase()
    .replace(/\.$/, "")
    .split(".")
    .filter(Boolean);
  if (labels.length < 2) return null;
  const lastTwo = labels.slice(-2).join(".");
  if (SECOND_LEVEL.has(lastTwo)) return labels.length >= 3 ? labels.slice(-3).join(".") : null;
  return lastTwo;
}

module.exports = { registrableBase, SECOND_LEVEL };
