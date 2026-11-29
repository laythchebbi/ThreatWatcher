/**
 * Mail campaigns: lookalikes of one account that are verified domains of
 * the same Microsoft Entra tenant (spec 2026-11-29-mail-ready-signals-design.md).
 * Computed from the stored sightings, never stored themselves.
 */
const { Sighting } = require("../models");
const { LEVELS } = require("./watch/severity");

/**
 * Add `campaignSize` to this cycle's mail facts: the number of distinct
 * lookalikes of the account in the same tenant, this batch included. Stored
 * rows of this domain that are in the batch are counted from the batch, so a
 * lookalike that moved tenant does not inflate its old one.
 * @param {{ _id: any, userId: any }} domain
 * @param {Map<string, any>} mail
 */
async function annotateCampaigns(domain, mail) {
  const byTenant = new Map();
  const add = (tenant, name) => {
    if (!byTenant.has(tenant)) byTenant.set(tenant, new Set());
    byTenant.get(tenant).add(name);
  };
  for (const [name, facts] of mail) if (facts.m365?.tenantId) add(facts.m365.tenantId, name);
  if (!byTenant.size) return;
  const rows = await Sighting.find(
    {
      userId: domain.userId,
      "mail.m365.tenantId": { $in: [...byTenant.keys()] },
      "mail.ownTenant": { $ne: true },
    },
    { lookalike: 1, domainId: 1, "mail.m365.tenantId": 1 }
  ).lean();
  for (const r of rows) {
    if (String(r.domainId) === String(domain._id) && mail.has(r.lookalike)) continue;
    add(r.mail.m365.tenantId, r.lookalike);
  }
  for (const facts of mail.values()) {
    const set = facts.m365?.tenantId && byTenant.get(facts.m365.tenantId);
    if (set) facts.campaignSize = set.size;
  }
}

/**
 * Every tenant shared by two or more of the account's lookalikes, worst first.
 * @returns {Promise<{ tenantId: string, lookalikes: string[], size: number, severity: string }[]>}
 */
async function campaignsFor(userId) {
  const rows = await Sighting.find(
    { userId, "mail.m365.tenantId": { $type: "string" }, "mail.ownTenant": { $ne: true } },
    { lookalike: 1, severity: 1, "mail.m365.tenantId": 1 }
  ).lean();
  const groups = new Map();
  for (const r of rows) {
    const id = r.mail.m365.tenantId;
    const g = groups.get(id) || { tenantId: id, names: new Set(), worst: 0 };
    g.names.add(r.lookalike);
    g.worst = Math.max(g.worst, LEVELS.indexOf(r.severity));
    groups.set(id, g);
  }
  return [...groups.values()]
    .filter((g) => g.names.size >= 2)
    .map((g) => ({
      tenantId: g.tenantId,
      lookalikes: [...g.names].sort(),
      size: g.names.size,
      severity: LEVELS[Math.max(0, g.worst)],
    }))
    .sort((a, b) => b.size - a.size || a.tenantId.localeCompare(b.tenantId));
}

module.exports = { annotateCampaigns, campaignsFor };
