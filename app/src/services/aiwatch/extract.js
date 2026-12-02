/**
 * The only parsing done on an assistant's answer: hosts and phone numbers.
 * Nothing else in the text is read, kept or interpreted (spec: "no free text").
 */

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const TLD = "(?:xn--[a-z0-9-]{1,59}|[a-z]{2,24})";
// A bare name: labels, a TLD, not inside a longer word, not an email local part.
const BARE = new RegExp(`(?<![\\w.@-])((?:${LABEL}\\.)+${TLD})(?![\\w-]|@|\\.[a-z0-9])`, "gi");
// Anything with a scheme; the authority runs to the first path, query or delimiter character.
const URL_RE = /\b[a-z][a-z0-9+.-]*:\/\/([^\s/?#<>()[\]"'`,;]+)/gi;
const EMAIL_RE = /[\w.+-]+@([a-z0-9.-]+\.[a-z]{2,24})\b/gi;
const HOSTNAME = new RegExp(`^(?:${LABEL}\\.)+${TLD}$`, "i");

// Bare names ending in a file extension are file names ("setup.exe", "node.js"), even when the
// extension is also a country code. In a URL or an email address any TLD is accepted.
const FILE_EXT = new Set(
  (
    "exe md json html htm js mjs cjs ts tsx jsx txt png jpg jpeg gif svg webp pdf csv xml yml yaml " +
    "log ini cfg conf py rb sh ps1 bat cmd css scss php asp aspx jsp doc docx xls xlsx ppt pptx zip " +
    "tar gz tgz rar 7z dll so msi apk dmg iso bin dat bak tmp mp3 mp4 mov avi wav ejs lock env"
  ).split(" ")
);

function cleanHost(raw) {
  let host = String(raw).toLowerCase();
  host = host.replace(/^.*@/, ""); // userinfo
  host = host.replace(/:\d*$/, ""); // port
  host = host.replace(/\.+$/, "");
  return HOSTNAME.test(host) ? host : null;
}

/**
 * Hosts named in `text`, lowercased and de-duplicated, in first-seen order.
 * @param {string} text
 * @returns {string[]}
 */
function extractHosts(text) {
  if (typeof text !== "string" || !text) return [];
  const out = new Set();
  for (const m of text.matchAll(URL_RE)) {
    const host = cleanHost(m[1]);
    if (host) out.add(host);
  }
  for (const m of text.matchAll(EMAIL_RE)) {
    const host = cleanHost(m[1]);
    if (host) out.add(host);
  }
  for (const m of text.matchAll(BARE)) {
    const host = cleanHost(m[1]);
    if (!host) continue;
    const tld = host.slice(host.lastIndexOf(".") + 1);
    if (FILE_EXT.has(tld)) continue;
    out.add(host);
  }
  return [...out];
}

// Starts with + or a digit, then digits and separators, ends on a digit; not glued to words.
const PHONE_RE = /(?<![\w.+$€£-])(\+?\d[\d \t().-]{7,22}\d)(?![\w-]|[.,]\d)/g;

/**
 * Phone numbers in `text`, normalised: "+" and digits when the country is known (written with
 * "+", or a 10/11-digit North American number), digits alone otherwise.
 * @param {string} text
 * @returns {string[]}
 */
function extractPhones(text) {
  if (typeof text !== "string" || !text) return [];
  const out = new Set();
  for (const m of text.matchAll(PHONE_RE)) {
    const raw = m[1];
    const digits = raw.replace(/\D/g, "");
    if (digits.length < 10 || digits.length > 15) continue;
    if (/^\d{4}[-./]\d{1,2}[-./]\d{1,2}/.test(raw)) continue; // a date
    const groups = raw
      .replace(/^\+/, "")
      .split(/[^\d]+/)
      .filter(Boolean);
    if (groups.length > 1) {
      if (groups.some((g) => g.length > 4)) continue; // ISBNs, references
      if (groups[groups.length - 1].length < 2) continue;
    }
    if (raw.startsWith("+")) out.add(`+${digits}`);
    else if (digits.length === 10 && /^[2-9]/.test(digits)) out.add(`+1${digits}`);
    else if (digits.length === 11 && digits.startsWith("1")) out.add(`+${digits}`);
    else out.add(digits);
  }
  return [...out];
}

module.exports = { extractHosts, extractPhones };
