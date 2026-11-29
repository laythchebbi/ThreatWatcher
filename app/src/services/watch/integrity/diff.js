const DAY_MS = 24 * 3600_000;
const STAGES = [null, "medium", "high", "critical"];
const LOCKS = ["client transfer prohibited", "server transfer prohibited"];
const DELETING = ["redemption period", "pending delete"];
const VIA = { spf: "SPF", mx: "MX", ns: "NS", cname: "CNAME" };

const day = (d) => new Date(d).toISOString().slice(0, 10);
const locked = (statuses = []) => statuses.some((s) => LOCKS.includes(s));
const deleting = (statuses = []) => statuses.filter((s) => DELETING.includes(s));
const sameSet = (a = [], b = []) => [...a].sort().join(",") === [...b].sort().join(",");

function daysLeft(expiresAt, now) {
  return Math.ceil((new Date(expiresAt).getTime() - now.getTime()) / DAY_MS);
}

/** null outside the window, then medium → high (7 days) → critical (1 day or expired). */
function expiryStage(expiresAt, now, windowDays) {
  if (!expiresAt) return null;
  const left = daysLeft(expiresAt, now);
  if (left <= 1) return "critical";
  if (left <= 7) return "high";
  if (left <= windowDays) return "medium";
  return null;
}

/**
 * Pure diff of one integrity run against the stored snapshot. Inputs that failed this
 * run are null and keep the previous value. Change kinds need a previous snapshot; state
 * kinds also fire on the first run, tagged baseline.
 * @param {{
 *   prev: object | null,
 *   rdap: object | null,
 *   ns: string[] | null,
 *   lame: { host: string, reason: string }[] | null,
 *   chain: { base: string, state: string, hosts?: { host: string, via: string }[] }[],
 *   certs: { key: string, names: string[], issuer: string, notBefore: Date, allowed: string[] }[],
 *   expiryDays: number,
 *   now: Date,
 * }} input
 * @returns {{ events: { lookalike: null, kind: string, severity: string, payload: object }[], expiryStage: string | null }}
 */
function integrityEvents({ prev, rdap, ns, lame, chain, certs, expiryDays, now }) {
  const first = !prev?.checkedAt;
  const events = [];
  const emit = (kind, severity, payload, stateKind = false) =>
    events.push({
      lookalike: null,
      kind,
      severity,
      payload: first && stateKind ? { ...payload, baseline: true } : payload,
    });
  const before = prev?.rdap || null;

  let stage = prev?.expiryStage ?? null;
  if (rdap) {
    stage = expiryStage(rdap.expiresAt, now, expiryDays);
    if (stage && STAGES.indexOf(stage) > STAGES.indexOf(prev?.expiryStage ?? null)) {
      const left = daysLeft(rdap.expiresAt, now);
      emit(
        "own_expiring",
        stage,
        {
          subject: day(rdap.expiresAt),
          detail:
            left <= 0
              ? "registration has expired"
              : `expires in ${left} day${left === 1 ? "" : "s"}`,
          expiresAt: rdap.expiresAt,
          daysLeft: left,
        },
        true
      );
    }
    const del = deleting(rdap.statuses);
    if (del.length && !deleting(before?.statuses).length)
      emit(
        "own_pending_delete",
        "critical",
        {
          subject: del.join(", "),
          detail: "restore the domain at the registrar now",
          statuses: del,
        },
        true
      );
    if (before && !first) {
      if (locked(before.statuses) && !locked(rdap.statuses))
        emit("own_transfer_unlocked", "high", {
          subject: rdap.registrar || "registrar",
          detail: "transfer lock removed; confirm the change with your registrar",
          statuses: rdap.statuses,
        });
      if (
        before.registrar &&
        rdap.registrar &&
        before.registrar.toLowerCase() !== rdap.registrar.toLowerCase()
      )
        emit("own_registrar_changed", "high", {
          subject: rdap.registrar,
          detail: `was ${before.registrar}`,
          from: before.registrar,
          to: rdap.registrar,
        });
      if (before.dnssec === true && rdap.dnssec === false)
        emit("own_dnssec_off", "high", {
          subject: "DS record removed",
          detail: "the parent zone no longer signs the delegation",
        });
    }
  }

  if (ns && ns.length && prev?.ns?.length && !first && !sameSet(prev.ns, ns)) {
    const added = ns.filter((n) => !prev.ns.includes(n));
    const removed = prev.ns.filter((n) => !ns.includes(n));
    emit("own_ns_changed", "high", {
      subject: (added.length ? added : ns).join(", "),
      detail: removed.length ? `was ${removed.join(", ")}` : "name servers changed",
      added,
      removed,
      ns,
    });
  }

  if (lame) {
    const known = new Set((prev?.lame || []).map((l) => l.host));
    const fresh = lame.filter((l) => !known.has(l.host));
    if (fresh.length)
      emit(
        "own_lame_delegation",
        "medium",
        {
          subject: fresh.map((l) => l.host).join(", "),
          detail: `no answer for the zone (${[...new Set(fresh.map((l) => l.reason))].join(", ")})`,
          hosts: fresh.map((l) => l.host),
        },
        true
      );
  }

  const wasFree = new Set((prev?.chain || []).filter((c) => c.state === "free").map((c) => c.base));
  for (const c of chain || []) {
    if (c.state !== "free" || wasFree.has(c.base)) continue;
    const via = (c.hosts || [])[0];
    emit(
      "own_chain_registrable",
      "critical",
      {
        subject: c.base,
        detail: `in ${VIA[via?.via] || "DNS"} via ${via?.host || c.base}; anyone can register it`,
        hosts: c.hosts || [],
      },
      true
    );
  }

  for (const v of certs || []) {
    const extra = v.names.length > 1 ? ` +${v.names.length - 1}` : "";
    emit(
      "own_cert_unauthorized",
      "high",
      {
        subject: `${v.names[0]}${extra}`,
        detail: `issued by ${v.issuer}; CAA allows ${v.allowed.join(", ") || "no CA"}`,
        names: v.names,
        issuer: v.issuer,
        notBefore: v.notBefore,
        allowed: v.allowed,
      },
      true
    );
  }

  return { events, expiryStage: stage };
}

/**
 * Next state of one retired domain, and its event when someone registered it. The first
 * check only records the state; "unknown" keeps the last known state.
 * @returns {{ patch: object, event: object | null }}
 */
function retiredOutcome(entry, result, now) {
  const patch = { checkedAt: now };
  if (result.state === "unknown") return { patch, event: null };
  patch.state = result.state;
  if (result.state === "registered") {
    patch.registrar = result.registrar || null;
    patch.registeredAt = result.registeredAt || null;
  }
  if (!entry.checkedAt || result.state !== "registered") return { patch, event: null };
  const newer =
    entry.state === "registered" &&
    result.registeredAt &&
    entry.registeredAt &&
    new Date(result.registeredAt) > new Date(entry.registeredAt);
  if (entry.state !== "free" && !newer) return { patch, event: null };
  const when = result.registeredAt ? `registered ${day(result.registeredAt)}` : "registered";
  return {
    patch,
    event: {
      lookalike: null,
      kind: "retired_reregistered",
      severity: "high",
      payload: {
        subject: entry.name,
        detail: result.registrar ? `${when} at ${result.registrar}` : when,
        registrar: result.registrar || null,
        registeredAt: result.registeredAt || null,
      },
    },
  };
}

/** Plain sentences for the Integrity panel, worst first. */
function integrityFindings({ rdap, lame, chain, caa }, now) {
  const out = [];
  for (const c of chain || [])
    if (c.state === "free") {
      const via = (c.hosts || [])[0];
      out.push(
        `${c.base} (${VIA[via?.via] || "DNS"}) can be registered by anyone. Register it or remove it from your records.`
      );
    }
  if (rdap) {
    if (deleting(rdap.statuses).length)
      out.push("The domain is in redemption or pending delete. Restore it at the registrar now.");
    if (rdap.expiresAt) {
      const left = daysLeft(rdap.expiresAt, now);
      if (left <= 0) out.push(`Registration expired on ${day(rdap.expiresAt)}.`);
      else if (left <= 60)
        out.push(
          `Registration expires in ${left} day${left === 1 ? "" : "s"} (${day(rdap.expiresAt)}). Renew it and turn on auto-renew.`
        );
    }
    if ((rdap.statuses || []).length && !locked(rdap.statuses))
      out.push("No transfer lock. Ask your registrar to set client transfer prohibited.");
    if (rdap.dnssec === false) out.push("DNSSEC is off: the parent zone holds no DS record.");
  }
  for (const l of lame || [])
    out.push(`Name server ${l.host} does not answer for the zone (${l.reason}).`);
  if (caa && caa.at === null)
    out.push("No CAA record: any certificate authority may issue for this domain.");
  return out;
}

module.exports = { integrityEvents, retiredOutcome, integrityFindings, expiryStage, daysLeft };
