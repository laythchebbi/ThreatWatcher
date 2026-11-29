// MSP console: organisations, client workspaces, roles and invites.
// Design: docs/superpowers/specs/2026-11-29-msp-console-design.md (§2 tenancy, §3 roles).
const crypto = require("node:crypto");
const HttpError = require("../lib/http-error");
const { User, Domain } = require("../models");
const { Organization, Membership, MspInvite, MspDomainLog, ROLES } = require("../models/msp");
const { createToken, hashToken } = require("./auth");

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Never a valid `scrypt$…` string, so verifyPassword always refuses it. */
const WORKSPACE_HASH = "!workspace";

/** Lowest role allowed to do each action. */
const MIN_ROLE = {
  "console.view": "viewer",
  "client.open": "viewer",
  "client.write": "analyst",
  "client.domains": "admin",
  "client.create": "admin",
  "client.remove": "admin",
  "members.view": "admin",
  "members.invite": "admin",
  "members.manage": "admin",
  "billing.view": "admin",
  "branding.edit": "owner",
};

/** @param {string} role @param {keyof typeof MIN_ROLE | string} action */
function can(role, action) {
  const min = MIN_ROLE[action];
  if (!min) throw new Error(`unknown action ${action}`);
  const have = ROLES.indexOf(role);
  return have >= 0 && have >= ROLES.indexOf(min);
}

const fail = (code, status = 400, message = code) => new HttpError(message, { status, code });

function requireRole(mem, action) {
  if (!mem || !can(mem.role, action)) throw fail("forbidden", 403);
}

/** @returns {Promise<any>} the person's membership, or null */
function membershipOf(personId) {
  return Membership.findOne({ userId: personId });
}

/** A new MSP with `person` as its owner. One MSP per person in phase 1. */
async function createOrg(person, { name }) {
  if (person.kind === "workspace") throw fail("forbidden", 403);
  if (!person.emailVerifiedAt) throw fail("email_unverified", 403);
  if (await Membership.exists({ userId: person._id })) throw fail("already_member", 409);
  const org = await Organization.create({ name, createdBy: person._id });
  try {
    const membership = await Membership.create({
      orgId: org._id,
      userId: person._id,
      role: "owner",
    });
    return { org, membership };
  } catch (err) {
    await Organization.deleteOne({ _id: org._id });
    if (err && err.code === 11000) throw fail("already_member", 409);
    throw err;
  }
}

/**
 * A client workspace: owns rows through `userId` like a person; nobody signs in to it.
 * @param {any} org @param {{ clientName: string, clientRef?: string }} fields
 */
function createClient(org, { clientName, clientRef }) {
  return User.create({
    kind: "workspace",
    mspId: org._id,
    clientName,
    clientRef: clientRef || undefined,
    email: `ws-${crypto.randomBytes(9).toString("hex")}@workspace.invalid`,
    passwordHash: WORKSPACE_HASH,
    emailVerifiedAt: new Date(),
  });
}

function seesAll(mem) {
  return mem.role === "owner" || mem.allClients !== false;
}

/** Clients this member may open, by name. */
function clientsFor(mem) {
  const q = { kind: "workspace", mspId: mem.orgId };
  if (!seesAll(mem)) q._id = { $in: mem.clientIds || [] };
  return User.find(q).sort({ clientName: 1 }).lean();
}

/** May this member open this workspace? */
function canOpen(mem, ws) {
  if (!mem || !ws || ws.kind !== "workspace") return false;
  if (String(ws.mspId) !== String(mem.orgId)) return false;
  if (!can(mem.role, "client.open")) return false;
  return seesAll(mem) || (mem.clientIds || []).some((id) => String(id) === String(ws._id));
}

/** Record a removed client domain for the monthly peak (billing). Idempotent. */
async function logDomainRemoval(ws, domain, removedAt = new Date()) {
  await MspDomainLog.updateOne(
    { domainId: domain._id },
    {
      $setOnInsert: {
        orgId: ws.mspId,
        workspaceId: ws._id,
        name: domain.name,
        addedAt: domain.createdAt || removedAt,
        removedAt,
      },
    },
    { upsert: true }
  );
}

/** Delete a client and every row it owns. Members and invites lose it from their lists. */
async function removeClient(org, ws) {
  if (!ws || ws.kind !== "workspace" || String(ws.mspId) !== String(org._id)) {
    throw fail("not_found", 404);
  }
  const now = new Date();
  for (const d of await Domain.find({ userId: ws._id }).lean()) await logDomainRemoval(ws, d, now);
  const { ownedModels } = require("./account");
  for (const Model of ownedModels()) await Model.deleteMany({ userId: ws._id });
  await User.deleteOne({ _id: ws._id, kind: "workspace" });
  await Membership.updateMany({ orgId: org._id }, { $pull: { clientIds: ws._id } });
  await MspInvite.updateMany({ orgId: org._id }, { $pull: { clientIds: ws._id } });
}

/** Keep only ids of this org's clients; any other id is an error. */
async function checkClientIds(orgId, ids) {
  const list = [...new Set((ids || []).map(String))];
  if (!list.length) return [];
  let found = [];
  try {
    found = await User.find({ _id: { $in: list }, kind: "workspace", mspId: orgId })
      .select("_id")
      .lean();
  } catch {
    throw fail("client_unknown");
  }
  if (found.length !== list.length) throw fail("client_unknown");
  return found.map((c) => c._id);
}

/**
 * An invite link for the actor's MSP. Admins cannot mint owners.
 * @param {any} actor @param {{ role: string, clientIds?: string[] }} fields
 * @returns {Promise<{ token: string, invite: any }>} the token is shown once and never stored
 */
async function createInvite(actor, { role, clientIds }) {
  requireRole(actor, "members.invite");
  if (!ROLES.includes(role)) throw fail("role_invalid");
  if (role === "owner" && actor.role !== "owner") throw fail("forbidden", 403);
  const ids = role === "owner" ? [] : await checkClientIds(actor.orgId, clientIds);
  const { token, hash } = createToken();
  const invite = await MspInvite.create({
    orgId: actor.orgId,
    role,
    allClients: ids.length === 0,
    clientIds: ids,
    tokenHash: hash,
    expiresAt: new Date(Date.now() + INVITE_TTL_MS),
    createdBy: actor.userId,
  });
  return { token, invite };
}

/** The open invite a token names, or null. */
function findInvite(token) {
  return MspInvite.findOne({
    tokenHash: hashToken(token),
    acceptedAt: { $exists: false },
    expiresAt: { $gt: new Date() },
  });
}

/** Join the invite's MSP. Single use; the claim is atomic. */
async function acceptInvite(token, person) {
  const invite = await findInvite(token);
  if (!invite) throw fail("invite_invalid");
  if (person.kind === "workspace") throw fail("forbidden", 403);
  if (!person.emailVerifiedAt) throw fail("email_unverified", 403);
  if (await Membership.exists({ userId: person._id })) throw fail("already_member", 409);
  const claimed = await MspInvite.findOneAndUpdate(
    { _id: invite._id, acceptedAt: { $exists: false } },
    { $set: { acceptedBy: person._id, acceptedAt: new Date() } },
    { new: true }
  );
  if (!claimed) throw fail("invite_invalid");
  const limited = claimed.allClients === false;
  return Membership.create({
    orgId: claimed.orgId,
    userId: person._id,
    role: claimed.role,
    allClients: !limited,
    clientIds: limited ? claimed.clientIds : [],
  });
}

async function revokeInvite(actor, inviteId) {
  requireRole(actor, "members.invite");
  await MspInvite.deleteOne({ _id: inviteId, orgId: actor.orgId, acceptedAt: { $exists: false } });
}

async function memberTarget(actor, memberId, nextRole) {
  requireRole(actor, "members.manage");
  const target = await Membership.findOne({ _id: memberId, orgId: actor.orgId });
  if (!target) throw fail("not_found", 404);
  if ((target.role === "owner" || nextRole === "owner") && actor.role !== "owner") {
    throw fail("forbidden", 403);
  }
  if (target.role === "owner" && nextRole !== "owner") {
    const owners = await Membership.countDocuments({ orgId: actor.orgId, role: "owner" });
    if (owners <= 1) throw fail("last_owner", 409);
  }
  return target;
}

/**
 * Change a member's role (and optionally their client list).
 * @param {any} actor @param {any} memberId @param {string} role @param {string[]} [clientIds]
 */
async function setRole(actor, memberId, role, clientIds) {
  if (!ROLES.includes(role)) throw fail("role_invalid");
  const target = await memberTarget(actor, memberId, role);
  const set = { role };
  if (role === "owner") Object.assign(set, { allClients: true, clientIds: [] });
  else if (clientIds !== undefined) {
    const ids = await checkClientIds(actor.orgId, clientIds);
    Object.assign(set, { allClients: ids.length === 0, clientIds: ids });
  }
  await Membership.updateOne({ _id: target._id }, { $set: set });
}

async function removeMember(actor, memberId) {
  const target = await memberTarget(actor, memberId, null);
  await Membership.deleteOne({ _id: target._id });
}

/** True when this person is the only owner of an MSP that still has clients. */
async function soleOwnerWithClients(personId) {
  const mem = await Membership.findOne({ userId: personId, role: "owner" }).lean();
  if (!mem) return false;
  const owners = await Membership.countDocuments({ orgId: mem.orgId, role: "owner" });
  if (owners > 1) return false;
  return Boolean(await User.exists({ kind: "workspace", mspId: mem.orgId }));
}

module.exports = {
  ROLES,
  MIN_ROLE,
  WORKSPACE_HASH,
  can,
  membershipOf,
  createOrg,
  createClient,
  clientsFor,
  canOpen,
  logDomainRemoval,
  removeClient,
  createInvite,
  findInvite,
  acceptInvite,
  revokeInvite,
  setRole,
  removeMember,
  soleOwnerWithClients,
};
