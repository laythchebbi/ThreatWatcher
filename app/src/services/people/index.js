// Executive name watch: people, consent and stored matches (spec 2026-11-29-exec-name-watch).
const { z } = require("zod");
const WatchedPerson = require("../../models/watchedPerson");
const PersonMatch = require("../../models/personMatch");

const { PERSON_SOURCES } = WatchedPerson;
const NOTICE_VERSION = "2026-11-29";
const MAX_PEOPLE = 20;
const RETENTION_DAYS = 180;
const DAY_MS = 24 * 3600_000;

const name = (label) =>
  z
    .string({ error: `Enter the ${label}.` })
    .trim()
    .min(1, `Enter the ${label}.`)
    .max(60, `Keep the ${label} to 60 characters.`)
    .refine((v) => /\p{L}/u.test(v), `Enter the ${label}.`);

const personForm = z.object({
  firstName: name("first name"),
  lastName: name("last name"),
  otherNames: z
    .string()
    .optional()
    .transform((v) =>
      (v || "")
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean)
    )
    .refine((v) => v.length <= 3, "Give at most three other names.")
    .refine((v) => v.every((s) => s.length <= 80), "Keep each other name to 80 characters."),
  common: z.literal("on").optional(),
  consentGivenBy: z
    .string({ error: "Say who consented." })
    .trim()
    .min(1, "Say who consented.")
    .max(80, "Keep who consented to 80 characters."),
  consentGivenAt: z
    .string({ error: "Enter the consent date." })
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Enter the consent date.")
    .transform((v) => new Date(`${v}T00:00:00Z`))
    .refine((d) => !Number.isNaN(d.getTime()), "Enter the consent date."),
  scope: z
    .union([z.string(), z.array(z.string())])
    .optional()
    .transform((v) => [...new Set(v === undefined ? [] : [v].flat())])
    .refine(
      (v) => v.length > 0 && v.every((s) => PERSON_SOURCES.includes(s)),
      "Tick at least one source the person agreed to."
    ),
  consentReference: z.string().trim().max(120, "Keep the reference to 120 characters.").optional(),
  noticeRead: z.literal("on", { error: "Confirm the person read the privacy notice." }),
});

/**
 * Add a watched person. Consent is mandatory; the person starts their first run at once.
 * @returns {Promise<{ person?: any, error?: string }>}
 */
async function addPerson(user, body, now = new Date()) {
  const parsed = personForm.safeParse(body || {});
  if (!parsed.success) return { error: parsed.error.issues[0].message };
  const f = parsed.data;
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  if (f.consentGivenAt.getTime() > today) return { error: "The consent date is in the future." };
  if ((await WatchedPerson.countDocuments({ userId: user._id })) >= MAX_PEOPLE)
    return { error: `You can watch at most ${MAX_PEOPLE} people.` };
  const person = await WatchedPerson.create({
    userId: user._id,
    firstName: f.firstName,
    lastName: f.lastName,
    otherNames: f.otherNames,
    common: f.common === "on",
    consent: {
      givenBy: f.consentGivenBy,
      givenAt: f.consentGivenAt,
      scope: f.scope,
      noticeVersion: NOTICE_VERSION,
      reference: f.consentReference || undefined,
      recordedBy: user._id,
      recordedAt: now,
    },
    nextRunAt: now,
  });
  return { person: person.toObject() };
}

/**
 * Remove a person and every match stored for them. Matches go first: a crash in between
 * leaves a person with no matches (removed again on retry), never orphan matches.
 * @returns {Promise<boolean>} false when the person is not this account's
 */
async function removePerson(user, personId) {
  const person = await WatchedPerson.findOne({ _id: personId, userId: user._id }, { _id: 1 });
  if (!person) return false;
  await PersonMatch.deleteMany({ personId: person._id });
  await WatchedPerson.deleteOne({ _id: person._id });
  return true;
}

/** @returns {Promise<boolean>} */
async function dismissMatch(user, matchId) {
  const r = await PersonMatch.updateOne(
    { _id: matchId, userId: user._id },
    { $set: { state: "dismissed" } }
  );
  return r.matchedCount === 1;
}

/** People of an account, each with open-match count and the 10 most recent matches. */
async function listPeople(user) {
  const list = await WatchedPerson.find({ userId: user._id }).sort({ createdAt: 1 }).lean();
  return Promise.all(
    list.map(async (person) => ({
      person,
      open: await PersonMatch.countDocuments({ personId: person._id, state: "open" }),
      total: await PersonMatch.countDocuments({ personId: person._id }),
      matches: await PersonMatch.find({ personId: person._id })
        .sort({ lastSeenAt: -1 })
        .limit(10)
        .lean(),
    }))
  );
}

/** When a match seen at `at` may be deleted. */
const expiresAt = (at) => new Date(at.getTime() + RETENTION_DAYS * DAY_MS);

module.exports = {
  NOTICE_VERSION,
  MAX_PEOPLE,
  RETENTION_DAYS,
  PERSON_SOURCES,
  addPerson,
  removePerson,
  dismissMatch,
  listPeople,
  expiresAt,
};
