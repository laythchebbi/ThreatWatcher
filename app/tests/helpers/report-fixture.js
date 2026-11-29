// One account with a month of activity (November 2026, UTC) for the report tests, plus a
// second account whose rows must never show up in the first one's report.
const H = 3600_000;
const at = (s) => new Date(s);

async function seedReport(m, { email = "r@example.com" } = {}) {
  const user = await m.User.create({
    email,
    passwordHash: "x",
    emailVerifiedAt: at("2026-10-01T00:00:00Z"),
    company: "Acme Corp",
    timezone: "UTC",
  });
  const other = await m.User.create({ email: `other-${email}`, passwordHash: "x" });
  const acme = await m.Domain.create({
    userId: user._id,
    name: "acme-corp.com",
    target: 1,
    posture: { checkedAt: at("2026-11-24T10:00:00Z"), grade: "B", findings: [] },
  });
  const north = await m.Domain.create({ userId: user._id, name: "northwind.com", target: 2 });
  const otherDomain = await m.Domain.create({ userId: other._id, name: "other.com" });

  const sighting = (domain, lookalike, extra) =>
    m.Sighting.create({ userId: domain.userId, domainId: domain._id, lookalike, ...extra });
  const s1 = await sighting(acme, "acme-corp-login.com", {
    firstSeenAt: at("2026-11-03T12:00:00Z"),
    rdap: { registeredAt: at("2026-11-03T02:00:00Z"), registrar: "Njalla" }, // 10 h
    dns: { resolves: true, a: ["203.0.113.5"], mx: [], ns: [] },
    http: { hasPasswordForm: true },
    severity: "critical",
  });
  const s2 = await sighting(acme, "acrne-corp.com", {
    firstSeenAt: at("2026-11-10T00:00:00Z"),
    rdap: { registeredAt: at("2026-11-06T00:00:00Z"), registrar: "NameCheap" }, // 96 h
    severity: "high",
    state: "dismissed",
  });
  await sighting(acme, "acme-corp.net", {
    firstSeenAt: at("2026-11-20T00:00:00Z"), // no RDAP date
    severity: "medium",
    state: "ignored",
  });
  await sighting(north, "northwind-pay.com", {
    firstSeenAt: at("2026-11-29T23:00:00Z"),
    rdap: { registeredAt: at("2026-09-30T23:00:00Z") }, // 60 days
    dns: { resolves: true, a: ["198.51.100.7"], mx: [], ns: [] },
    inactive: true,
    severity: "low",
  });
  // Outside the report: baseline, before and after the period, another account.
  await sighting(acme, "acme-c0rp.com", {
    firstSeenAt: at("2026-11-02T00:00:00Z"),
    baseline: true,
  });
  await sighting(acme, "acme-corp.org", { firstSeenAt: at("2026-10-31T23:59:59Z") });
  await sighting(acme, "acme-corp.info", { firstSeenAt: at("2026-12-01T00:00:00Z") });
  await sighting(otherDomain, "0ther.com", { firstSeenAt: at("2026-11-05T00:00:00Z") });

  const event = (domain, kind, when, extra = {}) =>
    m.Event.create({
      userId: domain.userId,
      domainId: domain._id,
      kind,
      severity: "low",
      at: at(when),
      ...extra,
    });
  await event(acme, "gone", "2026-11-25T00:00:00Z", { sightingId: s2._id });
  await event(acme, "gone", "2026-11-26T00:00:00Z", { sightingId: s2._id }); // same sighting
  await event(acme, "gone", "2026-10-25T00:00:00Z", { sightingId: s1._id }); // before
  await event(otherDomain, "gone", "2026-11-25T00:00:00Z", { sightingId: s1._id });

  const mention = (domain, sourceRef, extra) =>
    m.Mention.create({
      userId: domain.userId,
      domainId: domain._id,
      sourceRef,
      excerptHash: sourceRef,
      ...extra,
    });
  const m1 = await mention(acme, "hibp:AcmeBreach", {
    source: "hibp",
    firstSeenAt: at("2026-11-12T00:00:00Z"),
    matchedTerms: ["acme-corp.com"],
    severity: "high",
  });
  await mention(acme, "http://leakforumxyz.onion/t/1", {
    source: "darkweb",
    firstSeenAt: at("2026-11-15T00:00:00Z"),
    matchedTerms: ["acmepay"],
    severity: "critical",
  });
  await mention(acme, "hibp:OldBreach", {
    source: "hibp",
    firstSeenAt: at("2026-09-01T00:00:00Z"),
  });
  await mention(otherDomain, "hibp:OtherBreach", {
    source: "hibp",
    firstSeenAt: at("2026-11-12T00:00:00Z"),
  });

  const log = (domain, subject, subjectId, action, when) =>
    m.ActionLog.create({
      userId: domain.userId,
      domainId: domain._id,
      subject,
      subjectId,
      action,
      at: at(when),
    });
  await log(acme, "sighting", s2._id, "dismiss", "2026-11-11T00:00:00Z");
  await log(acme, "sighting", s1._id, "dismiss", "2026-11-12T00:00:00Z");
  await log(acme, "sighting", s1._id, "reopen", "2026-11-13T00:00:00Z");
  await log(acme, "sighting", s1._id, "ignore", "2026-10-13T00:00:00Z"); // before
  await log(acme, "mention", m1._id, "dismiss", "2026-11-14T00:00:00Z");
  await log(otherDomain, "sighting", s1._id, "dismiss", "2026-11-14T00:00:00Z");

  await m.PostureSnapshot.create({
    userId: user._id,
    domainId: acme._id,
    checkedAt: at("2026-10-27T10:00:00Z"),
    grade: "D",
  });
  await m.PostureSnapshot.create({
    userId: user._id,
    domainId: acme._id,
    checkedAt: at("2026-11-10T10:00:00Z"),
    grade: "C",
  });
  await m.PostureSnapshot.create({
    userId: user._id,
    domainId: acme._id,
    checkedAt: at("2026-11-24T10:00:00Z"),
    grade: "B",
  });

  return { user, other, acme, north, H };
}

module.exports = { seedReport };
