// Posture history for the report's trend. The watch cycle keeps only the latest posture on
// the domain; the report scheduler copies each new check into PostureSnapshot.
const { Domain, PostureSnapshot, Event } = require("../../models");

/**
 * Copy every domain's current posture that is not stored yet (one account's, or all).
 * @param {{ userId?: any }} [filter]
 * @returns {Promise<number>} snapshots added
 */
async function snapshotPostures(filter = {}) {
  const domains = await Domain.find(
    {
      ...(filter.userId ? { userId: filter.userId } : {}),
      "posture.grade": { $exists: true },
      "posture.checkedAt": { $exists: true },
    },
    { userId: 1, posture: 1 }
  ).lean();
  if (!domains.length) return 0;
  const res = await PostureSnapshot.bulkWrite(
    domains.map((d) => ({
      updateOne: {
        filter: { domainId: d._id, checkedAt: d.posture.checkedAt },
        update: {
          $setOnInsert: {
            userId: d.userId,
            grade: d.posture.grade,
            findings: d.posture.findings || [],
          },
        },
        upsert: true,
      },
    })),
    { ordered: false }
  );
  return res.upsertedCount;
}

/**
 * Grade at the start of the period, each check inside it, and the grade at the end.
 * @param {any[]} domains @param {Date} start @param {Date} end
 */
async function postureTrend(domains, start, end) {
  return Promise.all(
    domains.map(async (domain) => {
      const [before, inside, any, weakEvents] = await Promise.all([
        PostureSnapshot.findOne({ domainId: domain._id, checkedAt: { $lt: start } })
          .sort({ checkedAt: -1 })
          .lean(),
        PostureSnapshot.find({ domainId: domain._id, checkedAt: { $gte: start, $lt: end } })
          .sort({ checkedAt: 1 })
          .lean(),
        PostureSnapshot.exists({ domainId: domain._id }),
        Event.countDocuments({
          domainId: domain._id,
          kind: "posture_weak",
          at: { $gte: start, $lt: end },
        }),
      ]);
      let startGrade = before?.grade || null;
      let points = inside.map((s) => ({ at: s.checkedAt, grade: s.grade }));
      // No history yet (the feature is newer than the check): fall back to the live posture.
      const live = domain.posture;
      if (!any && live?.grade && live.checkedAt && live.checkedAt < end) {
        if (live.checkedAt >= start) points = [{ at: live.checkedAt, grade: live.grade }];
        else startGrade = live.grade;
      }
      const endGrade = points.length ? points[points.length - 1].grade : startGrade;
      return {
        domain: domain.name,
        start: startGrade,
        end: endGrade,
        points,
        weakEvents,
        earlier: startGrade !== null,
      };
    })
  );
}

module.exports = { snapshotPostures, postureTrend };
