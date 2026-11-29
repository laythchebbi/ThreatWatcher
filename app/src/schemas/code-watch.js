const MAX_LINES = 20;
// Same rule as the sources: letters, digits, . _ - and / for paths, @ for npm scopes.
const SAFE_NAME = /^@?[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

/**
 * Parse "platform:name" lines from a textarea. Blank lines are skipped; every bad line is
 * reported by number so the form can say which one to fix.
 * @param {unknown} text
 * @param {string[]} allowed platforms or ecosystems accepted on this list
 * @returns {{ items: { platform: string, name: string }[], errors: string[] }}
 */
function parseLines(text, allowed) {
  const items = [];
  const errors = [];
  const lines = String(text || "").split(/\r?\n/);
  const filled = lines.filter((l) => l.trim());
  if (filled.length > MAX_LINES) {
    return { items: [], errors: [`Keep each list to at most ${MAX_LINES} entries.`] };
  }
  const seen = new Set();
  lines.forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    const at = line.indexOf(":");
    const platform = at > 0 ? line.slice(0, at).trim().toLowerCase() : "";
    const name = at > 0 ? line.slice(at + 1).trim() : "";
    if (!allowed.includes(platform)) {
      errors.push(`Line ${i + 1}: start with one of ${allowed.join(", ")} and a colon.`);
    } else if (!name || name.length > 214 || !SAFE_NAME.test(name)) {
      errors.push(`Line ${i + 1}: "${line.slice(0, 60)}" is not a valid name.`);
    } else {
      const key = `${platform}:${name.toLowerCase()}`;
      if (!seen.has(key)) items.push({ platform, name });
      seen.add(key);
    }
  });
  return { items, errors };
}

module.exports = { parseLines, MAX_LINES, SAFE_NAME };
