const { extractContacts, KIND_ORDER } = require("./extract");

const KIND_LABELS = { iban: "IBAN", phone: "Phone", whatsapp: "WhatsApp", telegram: "Telegram" };

/** Phone and WhatsApp numbers with the same digits share a key. */
function linkKey({ kind, value }) {
  if ((kind === "phone" || kind === "whatsapp") && /^\+?\d+$/.test(value)) return `num:${value}`;
  if (kind === "whatsapp") return `wa:${value}`;
  if (kind === "iban") return `iban:${value}`;
  return `tg:${value}`;
}

/**
 * What the UI may print for one value. IBANs keep only the last 4 characters;
 * the full value stays on the server.
 * @returns {{ kindLabel: string, label: string, aria: string }}
 */
function present({ kind, value }) {
  const kindLabel = KIND_LABELS[kind] || kind;
  if (kind === "iban") {
    const last4 = String(value).slice(-4);
    return { kindLabel, label: `•••• ${last4}`, aria: `IBAN ending ${last4}` };
  }
  let label = String(value);
  const prefix = label.match(/^(group|message|invite):(.*)$/);
  if (prefix) label = `${prefix[1]} ${prefix[2]}`;
  return { kindLabel, label, aria: `${kindLabel} ${label}` };
}

/**
 * Values that appear on two or more distinct lookalikes (pure).
 * @param {{ _id: unknown, domainId: unknown, lookalike: string, contacts?: { kind: string, value: string }[] }[]} rows
 * @returns {{ key: string, kind: string, kinds: Set<string>, value: string, sightings: { _id: unknown, domainId: unknown, lookalike: string }[] }[]}
 */
function groupShared(rows) {
  const byKey = indexRows(rows);
  return [...byKey.values()]
    .filter((g) => g.sightings.length >= 2)
    .sort(
      (a, b) =>
        b.sightings.length - a.sightings.length ||
        KIND_ORDER.indexOf(a.kind) - KIND_ORDER.indexOf(b.kind) ||
        a.key.localeCompare(b.key)
    );
}

function indexRows(rows) {
  /** @type {Map<string, { key: string, kind: string, kinds: Set<string>, value: string, sightings: any[] }>} */
  const byKey = new Map();
  for (const row of rows) {
    for (const c of row.contacts || []) {
      const key = linkKey(c);
      let g = byKey.get(key);
      if (!g) {
        g = { key, kind: c.kind, kinds: new Set(), value: c.value, sightings: [] };
        byKey.set(key, g);
      }
      g.kinds.add(c.kind);
      if (!g.sightings.some((s) => String(s._id) === String(row._id)))
        g.sightings.push({ _id: row._id, domainId: row.domainId, lookalike: row.lookalike });
    }
  }
  for (const g of byKey.values())
    g.sightings.sort((a, b) => a.lookalike.localeCompare(b.lookalike));
  return byKey;
}

/**
 * Everything the domain page shows about contacts: values per sighting, the
 * shared values that involve this domain, and values in leak mention excerpts
 * with the lookalikes that carry them. Scoped to one user; ignored sightings
 * (defensive registrations, the user's own) are left out. Mention values are
 * extracted from the stored excerpt here and never stored.
 */
async function contactsView({ userId, domainId, mentions = [] }, { Sighting, Domain }) {
  const [rows, domains] = await Promise.all([
    Sighting.find(
      { userId, state: { $ne: "ignored" }, "http.contacts.0": { $exists: true } },
      { lookalike: 1, domainId: 1, "http.contacts": 1 }
    ).lean(),
    Domain.find({ userId }, { name: 1 }).lean(),
  ]);
  const domainName = new Map(domains.map((d) => [String(d._id), d.name]));
  const here = String(domainId);
  const flat = rows.map((r) => ({
    _id: r._id,
    domainId: r.domainId,
    lookalike: r.lookalike,
    contacts: r.http?.contacts || [],
  }));
  const byKey = indexRows(flat);
  const link = (s) => ({
    name: s.lookalike,
    domain: domainName.get(String(s.domainId)) || "",
    href: String(s.domainId) === here ? `#s-${s._id}` : `/domains/${s.domainId}#s-${s._id}`,
  });

  const shared = groupShared(flat)
    .filter((g) => g.sightings.some((s) => String(s.domainId) === here))
    .map((g, index) => ({
      index,
      key: g.key,
      ...present(g),
      // One number seen as a phone on one page and on WhatsApp on another.
      ...(g.kinds.size > 1 ? { kindLabel: "Phone / WhatsApp" } : {}),
      lookalikes: g.sightings.map(link),
    }));
  const groupOf = new Map(shared.map((g) => [g.key, g.index]));

  /** @type {Record<string, any[]>} */
  const bySighting = {};
  for (const row of flat) {
    if (String(row.domainId) !== here) continue;
    bySighting[String(row._id)] = row.contacts.map((c) => {
      const key = linkKey(c);
      return {
        ...present(c),
        shared: groupOf.has(key) ? byKey.get(key).sightings.length : 0,
        group: groupOf.has(key) ? groupOf.get(key) : null,
      };
    });
  }

  /** @type {Record<string, any[]>} */
  const byMention = {};
  for (const m of mentions) {
    const found = extractContacts({ text: m.excerpt || "" });
    if (!found.length) continue;
    byMention[String(m._id)] = found.map((c) => ({
      ...present(c),
      lookalikes: (byKey.get(linkKey(c))?.sightings || []).map(link),
    }));
  }

  // Group keys hold full values; the view only needs the index.
  for (const g of shared) delete g.key;
  return { bySighting, shared, byMention };
}

module.exports = { linkKey, present, groupShared, contactsView, KIND_LABELS };
