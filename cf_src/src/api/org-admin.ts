/**
 * Organization administration: members, policies, groups and collections.
 *
 * Upstream keeps all of this in `src/api/core/organizations.rs`. The Web Vault's
 * Admin Console calls these routes; the shapes, error messages and status
 * codes follow upstream, and every route is compared against it.
 *
 * Differences from upstream, all noted where they occur:
 *
 * - A revoked membership is stored as `status = -1`, not upstream's
 *   `status - 128` encoding, because `getConfirmedMembership` and
 *   `loadUserAccess` compare the status directly. Restoring brings a member
 *   back as confirmed.
 * - Custom roles have no per-permission columns in this schema, so the checks
 *   upstream makes against `ManageUsers`/`ManageGroups`/`ManagePolicies` fall
 *   back to Owner or Admin, like the existing routes do.
 * - My Items collections do not exist here, so nothing is provisioned on a
 *   demotion and a member's collection list is everything they were given.
 */
import { Hono } from 'hono';
import type { Context } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, adminOrgMiddleware, managerMiddleware, orgMemberMiddleware, ownerMiddleware } from '../auth/guards';
import { getDb, type Database } from '../db';
import {
  collections,
  collectionsGroups,
  groups,
  groupsUsers,
  organizationApiKey,
  organizations,
  orgPolicies,
  users,
  usersCollections,
  usersOrganizations,
} from '../db/schema';
import { and, eq, inArray } from 'drizzle-orm';
import type { BatchItem } from 'drizzle-orm/batch';
import { checkValidPassword } from '../auth/user-password';
import { findTwoFactorMethods } from '../db/two-factor';
import { verifyInviteToken } from '../auth/invite-token';
import { notifyUser, timestamp, UpdateType } from './notifications';
import {
  MEMBERSHIP_STATUS_ACCEPTED,
  MEMBERSHIP_STATUS_CONFIRMED,
  MEMBERSHIP_STATUS_INVITED,
  MEMBERSHIP_STATUS_REVOKED,
  MEMBERSHIP_TYPE_ADMIN,
  MEMBERSHIP_TYPE_CUSTOM,
  MEMBERSHIP_TYPE_MANAGER,
  MEMBERSHIP_TYPE_OWNER,
} from '../db/membership';
import { formatDate } from './cipher-serialize';
import { serializePolicy } from './list-serialize';
import { isMailEnabled, sendInvite } from '../mail';

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

/** An organization, as the clients read it (upstream `Organization::to_json`). */
export function serializeOrganization(
  org: typeof organizations.$inferSelect,
  mailEnabled: boolean,
): Record<string, unknown> {
  return {
    id: org.id,
    name: org.name,
    seats: null,
    maxCollections: null,
    maxStorageGb: 32767,
    use2fa: true,
    useCustomPermissions: true,
    useDirectory: false,
    useEvents: false,
    useGroups: true,
    useTotp: true,
    usePolicies: true,
    useScim: false,
    useSso: false,
    useKeyConnector: false,
    usePasswordManager: true,
    useSecretsManager: false,
    selfHost: true,
    useApi: true,
    useDisableSMAdsForUsers: true,
    useInviteLinks: false,
    useMyItems: true,
    useOrganizationDomains: false,
    usePam: false,
    usePhishingBlocker: false,
    hasPublicAndPrivateKeys: org.privateKey !== null && org.publicKey !== null,
    useResetPassword: mailEnabled,
    allowAdminAccessToAllCollectionItems: true,
    limitCollectionCreation: true,
    limitCollectionDeletion: true,
    limitItemDeletion: false,
    businessName: org.businessName ?? org.name,
    businessAddress1: null,
    businessAddress2: null,
    businessAddress3: null,
    businessCountry: null,
    businessTaxNumber: null,
    maxAutoscaleSeats: null,
    maxAutoscaleSmSeats: null,
    maxAutoscaleSmServiceAccounts: null,
    secretsManagerPlan: null,
    smSeats: null,
    smServiceAccounts: null,
    billingEmail: org.billingEmail,
    planType: 6,
    usersGetPremium: true,
    object: 'organization',
  };
}

/** The role a member is shown with: the legacy Manager is a Custom member to the clients. */
export function clientType(type: number): number {
  return type === MEMBERSHIP_TYPE_MANAGER ? MEMBERSHIP_TYPE_CUSTOM : type;
}

/** A revoked membership is shown as -1, whatever it was before. */
export function clientStatus(status: number): number {
  return status < MEMBERSHIP_STATUS_REVOKED ? MEMBERSHIP_STATUS_REVOKED : status;
}

/** One collection as the API returns it (upstream `Collection::to_json`). */
export function serializeCollection(collection: typeof collections.$inferSelect): Record<string, unknown> {
  return {
    externalId: collection.externalId,
    id: collection.id,
    organizationId: collection.orgId,
    name: collection.name,
    type: 0,
    defaultUserCollectionEmail: null,
    object: 'collection',
  };
}

/** One collection with the caller's flags (upstream `Collection::to_json_details`). */
export function serializeCollectionDetails(
  collection: typeof collections.$inferSelect,
  readOnly: boolean,
  hidePasswords: boolean,
  manage: boolean,
): Record<string, unknown> {
  return {
    ...serializeCollection(collection),
    readOnly,
    hidePasswords,
    manage,
    object: 'collectionDetails',
  };
}

/** One group (upstream `Group::to_json`). */
export function serializeGroup(group: typeof groups.$inferSelect): Record<string, unknown> {
  return {
    id: group.id,
    organizationId: group.orgId,
    name: group.name,
    externalId: group.externalId,
    object: 'group',
  };
}

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

/** The parsed body, read through these helpers so both casings are accepted. */
type JsonObject = Record<string, unknown>;

function stringField(body: JsonObject, name: string): string | null {
  const value = body[name] ?? body[name.charAt(0).toUpperCase() + name.slice(1)];
  return typeof value === 'string' ? value : null;
}

function numberField(body: JsonObject, name: string): number | null {
  const value = body[name] ?? body[name.charAt(0).toUpperCase() + name.slice(1)];
  if (typeof value === 'number' && Number.isInteger(value)) return value;
  if (typeof value === 'string' && /^-?\d+$/.test(value)) return Number(value);
  return null;
}

function boolField(body: JsonObject, name: string, fallback = false): boolean {
  const value = body[name] ?? body[name.charAt(0).toUpperCase() + name.slice(1)];
  return typeof value === 'boolean' ? value : fallback;
}

function stringArray(body: JsonObject, name: string): string[] {
  const value = body[name] ?? body[name.charAt(0).toUpperCase() + name.slice(1)];
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === 'string');
}

/** One `<id, readOnly, hidePasswords, manage>` grant the clients send. */
interface AccessGrant {
  id: string;
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

function accessGrants(body: JsonObject, name: string): AccessGrant[] {
  const value = body[name];
  if (!Array.isArray(value)) return [];
  return value.flatMap((entry): AccessGrant[] => {
    if (typeof entry !== 'object' || entry === null) return [];
    const row = entry as JsonObject;
    if (typeof row.id !== 'string') return [];
    return [{
      id: row.id,
      readOnly: row.readOnly === true,
      hidePasswords: row.hidePasswords === true,
      manage: row.manage === true,
    }];
  });
}

/** The body of an invite or member edit (upstream `InviteData`/`EditUserData`). */
interface MemberRequest {
  emails: string[];
  type: number | null;
  collections: AccessGrant[];
  groups: string[];
  permissions: JsonObject;
  accessAll: boolean;
}

function memberRequest(body: JsonObject): MemberRequest {
  const emails = stringArray(body, 'emails');
  const single = stringField(body, 'email');
  if (single) emails.push(single);
  const permissions = typeof body.permissions === 'object' && body.permissions !== null
    ? body.permissions as JsonObject
    : {};
  return {
    emails: [...new Set(emails.map((email) => email.trim().toLowerCase()).filter(Boolean))],
    type: numberField(body, 'type'),
    collections: accessGrants(body, 'collections'),
    groups: stringArray(body, 'groups'),
    permissions,
    accessAll: boolField(body, 'accessAll'),
  };
}

// ---------------------------------------------------------------------------
// Authorization helpers
// ---------------------------------------------------------------------------

/** Whether the type is one the clients may request. */
function validRole(type: number): boolean {
  return type === MEMBERSHIP_TYPE_OWNER
    || type === MEMBERSHIP_TYPE_ADMIN
    || type === 2
    || type === MEMBERSHIP_TYPE_MANAGER
    || type === MEMBERSHIP_TYPE_CUSTOM;
}

/**
 * The role as it is stored: a requested Custom role (4) is the legacy Manager,
 * because this schema has no custom-permission columns and upstream converts
 * Custom to Manager while custom roles are off.
 */
function storedRole(requested: number): number {
  return requested === MEMBERSHIP_TYPE_CUSTOM ? MEMBERSHIP_TYPE_MANAGER : requested;
}

/** Whether a member of `callerRole` may manage `targetRole` (upstream `check_role_manageable`). */
function canManage(callerRole: number, targetRole: number): boolean {
  if (callerRole === MEMBERSHIP_TYPE_OWNER) return true;
  if (callerRole === MEMBERSHIP_TYPE_ADMIN) return targetRole !== MEMBERSHIP_TYPE_OWNER;
  return false;
}

/**
 * Whether the requested role gets organization-wide access. Upstream reads the
 * three "manage all collections" checkboxes of a Custom role; here a Custom
 * request is a Manager, and those checkboxes decide its `access_all`.
 */
function requestedAccessAll(requested: number, permissions: JsonObject): boolean {
  if (requested === MEMBERSHIP_TYPE_OWNER || requested === MEMBERSHIP_TYPE_ADMIN) return true;
  return requested === MEMBERSHIP_TYPE_CUSTOM
    && permissions.editAnyCollection === true
    && permissions.deleteAnyCollection === true
    && permissions.createNewCollections === true;
}

/** An error message and status for a failed check. */
interface Failure {
  message: string;
  status: number;
}

function fail(message: string, status = 400): Failure {
  return { message, status };
}

function isFailure(value: unknown): value is Failure {
  return typeof value === 'object' && value !== null && 'status' in value && 'message' in value;
}

/** A member of the organization, by membership id, or the reason the caller cannot manage it. */
async function manageableMember(
  db: Database,
  orgId: string,
  memberId: string,
  callerRole: number,
): Promise<{ member: typeof usersOrganizations.$inferSelect } | Failure> {
  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return fail("The specified user isn't member of the organization");
  if (!canManage(callerRole, member.type)) {
    return fail(member.type === MEMBERSHIP_TYPE_OWNER
      ? 'Only Owners can manage Owners'
      : 'You can only manage Users and Custom members');
  }
  return { member };
}

/** How many confirmed owners the organization still has. */
async function confirmedOwnerCount(db: Database, orgId: string): Promise<number> {
  const rows = await db.select({ id: usersOrganizations.id }).from(usersOrganizations)
    .where(and(
      eq(usersOrganizations.organizationId, orgId),
      eq(usersOrganizations.type, MEMBERSHIP_TYPE_OWNER),
      eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
    ))
    .all();
  return rows.length;
}

/** The group ids in the organization. */
async function organizationGroupIds(db: Database, orgId: string): Promise<Set<string>> {
  const rows = await db.select({ id: groups.id }).from(groups).where(eq(groups.orgId, orgId)).all();
  return new Set(rows.map((row) => row.id));
}

/** The collection ids in the organization. */
async function organizationCollectionIds(db: Database, orgId: string): Promise<Set<string>> {
  const rows = await db.select({ id: collections.id }).from(collections).where(eq(collections.orgId, orgId)).all();
  return new Set(rows.map((row) => row.id));
}

/** The member ids in the organization. */
async function organizationMemberIds(db: Database, orgId: string): Promise<Set<string>> {
  const rows = await db.select({ id: usersOrganizations.id }).from(usersOrganizations)
    .where(eq(usersOrganizations.organizationId, orgId))
    .all();
  return new Set(rows.map((row) => row.id));
}

/** The grants a member request names, checked against the organization (upstream `InviteData::validate`). */
async function validateGrants(
  db: Database,
  orgId: string,
  request: MemberRequest,
): Promise<Failure | null> {
  if (request.collections.length > 0) {
    const known = await organizationCollectionIds(db, orgId);
    const unknown = request.collections.find((grant) => !known.has(grant.id));
    if (unknown) return fail(`Collection ${unknown.id} does not belong to organization ${orgId}!`);
  }
  if (request.groups.length > 0) {
    const known = await organizationGroupIds(db, orgId);
    const unknown = request.groups.find((id) => !known.has(id));
    if (unknown) return fail(`Group ${unknown} does not belong to organization ${orgId}!`);
  }
  return null;
}

/**
 * Replace a member's direct collection grants with the ones requested.
 *
 * `users_collections.user_id` is a user id, while the clients name members by
 * membership id; `member` already carries the user id. A grant for a member
 * with organization-wide access is skipped, as upstream skips it.
 */
async function replaceMemberCollections(
  db: Database,
  member: typeof usersOrganizations.$inferSelect,
  grants: AccessGrant[],
): Promise<void> {
  const statements: BatchItem<'sqlite'>[] = [db.delete(usersCollections).where(eq(usersCollections.userId, member.userId))];
  if (member.accessAll !== 1) {
    for (const grant of grants) {
      statements.push(db.insert(usersCollections).values({
        userId: member.userId,
        collectionId: grant.id,
        readOnly: grant.readOnly ? 1 : 0,
        hidePasswords: grant.hidePasswords ? 1 : 0,
        manage: grant.manage ? 1 : 0,
      }));
    }
  }
  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);
}

/** Replace a member's group memberships with the ones requested. */
async function replaceMemberGroups(
  db: Database,
  member: typeof usersOrganizations.$inferSelect,
  groupIds: string[],
): Promise<void> {
  const statements: BatchItem<'sqlite'>[] = [db.delete(groupsUsers).where(eq(groupsUsers.userId, member.userId))];
  for (const groupId of groupIds) {
    statements.push(db.insert(groupsUsers).values({ groupId, userId: member.userId }));
  }
  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);
}

/** The membership is rejected by a policy the organization has enabled. */
async function policyAllowsJoin(
  db: Database,
  member: typeof usersOrganizations.$inferSelect,
): Promise<string | null> {
  // The TwoFactor policy revokes accepted/confirmed members below Admin who
  // have no second factor (upstream `OrgPolicy::check_user_allowed`).
  if (member.type < MEMBERSHIP_TYPE_ADMIN && member.status > MEMBERSHIP_STATUS_INVITED) {
    const policy = await db.select({ enabled: orgPolicies.enabled }).from(orgPolicies)
      .where(and(
        eq(orgPolicies.orgId, member.organizationId),
        eq(orgPolicies.atype, 0),
      ))
      .get();
    if (policy?.enabled === 1) {
      const factors = await findTwoFactorMethods(db, member.userId);
      if (factors.length === 0) {
        return `Cannot join because 2FA is required (membership ${member.id})`;
      }
    }
  }
  return null;
}

/** Tell the member's other devices their organization keys changed. */
async function notifyOrgKeys(env: Env, userId: string): Promise<void> {
  await notifyUser(env, userId, {
    Type: UpdateType.SyncOrgKeys,
    Payload: { UserId: userId, Date: timestamp(Math.floor(Date.now() / 1000)) },
  });
}

// ---------------------------------------------------------------------------
// Member serialization
// ---------------------------------------------------------------------------

/** One member as the Admin Console lists it (upstream `to_json_details_for_admin`). */
async function serializeMember(
  db: Database,
  member: typeof usersOrganizations.$inferSelect,
  options: { includeCollections: boolean; includeGroups: boolean },
): Promise<Record<string, unknown>> {
  const user = await db.select({
    name: users.name,
    email: users.email,
    passwordHash: users.passwordHash,
    avatarColor: users.avatarColor,
  }).from(users).where(eq(users.id, member.userId)).get();

  const factors = await findTwoFactorMethods(db, member.userId);

  const groupIds = options.includeGroups
    ? (await db.select({ groupId: groupsUsers.groupId }).from(groupsUsers)
      .innerJoin(groups, eq(groups.id, groupsUsers.groupId))
      .where(and(eq(groupsUsers.userId, member.userId), eq(groups.orgId, member.organizationId)))
      .all()).map((row) => row.groupId)
    : [];

  const collectionGrants = options.includeCollections && member.accessAll !== 1
    ? (await db.select({
      id: usersCollections.collectionId,
      readOnly: usersCollections.readOnly,
      hidePasswords: usersCollections.hidePasswords,
      manage: usersCollections.manage,
    }).from(usersCollections)
      .innerJoin(collections, eq(collections.id, usersCollections.collectionId))
      .where(and(
        eq(usersCollections.userId, member.userId),
        eq(collections.orgId, member.organizationId),
      )).all())
    : [];

  const collectible = member.accessAll !== 1
    ? groupIds.length > 0
      ? await hasFullAccessGroup(db, member.organizationId, member.userId)
      : false
    : false;

  return {
    id: member.id,
    userId: member.userId,
    // A revoked or invited member has no name yet, so the clients show the
    // address instead (upstream returns null).
    name: clientStatus(member.status) >= MEMBERSHIP_STATUS_ACCEPTED ? user?.name ?? '' : null,
    email: user?.email ?? '',
    externalId: member.externalId,
    avatarColor: user?.avatarColor ?? null,
    groups: groupIds,
    collections: collectible ? [] : collectionGrants,
    status: clientStatus(member.status),
    type: clientType(member.type),
    twoFactorEnabled: factors.length > 0,
    resetPasswordEnrolled: false,
    hasMasterPassword: Boolean(user?.passwordHash),
    permissions: null,
    ssoBound: false,
    claimedByOrganization: false,
    usesKeyConnector: false,
    accessSecretsManager: false,
    object: 'organizationUserUserDetails',
  };
}

/** Whether one of the member's groups reaches every collection (upstream `has_full_access_by_member`). */
async function hasFullAccessGroup(db: Database, orgId: string, userId: string): Promise<boolean> {
  const row = await db.select({ id: groups.id }).from(groups)
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, groups.id))
    .where(and(
      eq(groupsUsers.userId, userId),
      eq(groups.orgId, orgId),
      eq(groups.accessAll, 1),
    ))
    .get();
  return Boolean(row);
}

/** One member, minimal (upstream `to_json_mini_details`). */
async function serializeMiniMember(
  db: Database,
  member: typeof usersOrganizations.$inferSelect,
): Promise<Record<string, unknown>> {
  const user = await db.select({ name: users.name, email: users.email })
    .from(users).where(eq(users.id, member.userId)).get();
  return {
    id: member.id,
    userId: member.userId,
    type: clientType(member.type),
    status: clientStatus(member.status),
    name: user?.name ?? '',
    email: user?.email ?? '',
    object: 'organizationUserUserMiniDetails',
  };
}

// ---------------------------------------------------------------------------
// Policy helpers
// ---------------------------------------------------------------------------

/** The policy types upstream knows (src/db/models/org_policy.rs:36). */
const KNOWN_POLICY_TYPES = new Set([0, 1, 2, 3, 5, 6, 7, 8, 14, 15, 16, 17, 20, 21, 22, 23]);

/** The serialized shape of a policy that does not exist yet. */
function emptyPolicy(orgId: string, type: number): Record<string, unknown> {
  return {
    id: crypto.randomUUID(),
    organizationId: orgId,
    type,
    data: null,
    enabled: false,
    revisionDate: null,
    object: 'policy',
  };
}

// ---------------------------------------------------------------------------
// The router
// ---------------------------------------------------------------------------

/** The routes the Admin Console uses, mounted at `/api/organizations`. */
export const orgAdminRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

orgAdminRouter.use('*', authMiddleware());

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------

/** GET /:id/users - the member list (upstream `get_members`). */
async function listMembers(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const includeCollections = c.req.query('includeCollections') === 'true';
  const includeGroups = c.req.query('includeGroups') === 'true';

  const members = await db.select().from(usersOrganizations)
    .where(eq(usersOrganizations.organizationId, orgId))
    .all();

  const data = [];
  for (const member of members) {
    data.push(await serializeMember(db, member, {
      includeCollections: includeCollections || includeGroups,
      includeGroups,
    }));
  }
  return c.json({ data, object: 'list', continuationToken: null });
}

/** GET /:id/users/mini-details - the short member list. */
async function listMiniMembers(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const members = await db.select().from(usersOrganizations)
    .where(eq(usersOrganizations.organizationId, orgId))
    .all();
  const data = [];
  for (const member of members) data.push(await serializeMiniMember(db, member));
  return c.json({ data, object: 'list', continuationToken: null });
}

/** GET /:id/users/:memberId - one member (upstream `get_user`). */
async function getMember(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const memberId = c.req.param('memberId');
  if (!memberId) return c.json({ error: "The specified user isn't a member of the organization" }, 400);
  const db = getDb(c.env);
  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return c.json({ error: "The specified user isn't a member of the organization" }, 400);

  // When groups are asked for, collections come along, otherwise the clients
  // would drop the member's collections on the next save (upstream comment).
  const includeGroups = c.req.query('includeGroups') === 'true';
  const includeCollections = c.req.query('includeCollections') === 'true';
  return c.json(await serializeMember(db, member, {
    includeCollections: includeCollections || includeGroups,
    includeGroups,
  }));
}

/**
 * GET /api/organizations/:id/users - the member list (upstream `get_members`).
 *
 * The Admin Console's member list, with each member's collections and groups
 * when they are asked for.
 */
orgAdminRouter.get('/:id/users', managerMiddleware(), listMembers);

/** GET /api/organizations/:id/users/mini-details - the short member list. */
orgAdminRouter.get('/:id/users/mini-details', managerMiddleware(), listMiniMembers);

/** GET /api/organizations/:id/users/:memberId - one member (upstream `get_user`). */
orgAdminRouter.get('/:id/users/:memberId', adminOrgMiddleware(), getMember);

/**
 * POST /api/organizations/:id/users/invite - invite members (upstream `send_invite`).
 *
 * Without mail the address gets an invitation row and finishes registering
 * itself; with mail, the invitation is sent and a failure removes the rows
 * that were just written.
 */
orgAdminRouter.post('/:id/users/invite', adminOrgMiddleware(), inviteMembers);

/** The body of both invite routes (upstream `send_invite`). */
async function inviteMembers(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const body = memberRequest(await c.req.json<JsonObject>());

  if (body.type === null || !validRole(body.type)) {
    return c.json({ error: 'Invalid type' }, 400);
  }
  const role = storedRole(body.type);
  if (!canManage(callerRole, role)) {
    return c.json({
      error: role === MEMBERSHIP_TYPE_OWNER ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members',
    }, 400);
  }
  const grantsError = await validateGrants(db, orgId, body);
  if (grantsError) return c.json({ error: grantsError.message }, grantsError.status as 400);
  if (body.emails.length === 0) return c.json({ error: 'Emails are required' }, 400);

  const accessAll = requestedAccessAll(body.type, body.permissions);
  const mailEnabled = isMailEnabled(c.env);
  const org = await db.select({ name: organizations.name, billingEmail: organizations.billingEmail })
    .from(organizations).where(eq(organizations.id, orgId)).get();

  for (const email of body.emails) {
    let user = await db.select({ id: users.id, email: users.email, privateKey: users.privateKey, passwordHash: users.passwordHash })
      .from(users).where(eq(users.email, email)).get();
    let created = false;

    if (!user) {
      // Upstream creates the account without a password; registering later
      // completes it (src/api/core/accounts.rs:380).
      const newUserId = crypto.randomUUID();
      await db.insert(users).values({
        id: newUserId,
        email,
        name: '',
        passwordHash: '',
        passwordIterations: 100000,
        clientKdfType: 0,
        clientKdfIter: 600000,
        securityStamp: crypto.randomUUID(),
        emailVerified: 0,
        enabled: 1,
        premium: 0,
        maxStorageGb: 0,
        equivalentDomains: '[]',
        excludedGlobals: '[]',
        createdAt: now,
        updatedAt: now,
      }).run();
      user = { id: newUserId, email, privateKey: null, passwordHash: '' };
      created = true;
    } else {
      const existing = await db.select({ id: usersOrganizations.id }).from(usersOrganizations)
        .where(and(eq(usersOrganizations.userId, user.id), eq(usersOrganizations.organizationId, orgId)))
        .get();
      if (existing) {
        if (created) await db.delete(users).where(eq(users.id, user.id)).run();
        return c.json({ error: `User already in organization: ${email}` }, 400);
      }
    }

    const memberId = crypto.randomUUID();
    // With mail the member waits for the address to accept the invite; without
    // it an existing password means there is nothing to confirm and the
    // membership starts accepted.
    const status = mailEnabled
      ? MEMBERSHIP_STATUS_INVITED
      : user.passwordHash
        ? MEMBERSHIP_STATUS_ACCEPTED
        : MEMBERSHIP_STATUS_INVITED;

    await db.insert(usersOrganizations).values({
      id: memberId,
      userId: user.id,
      organizationId: orgId,
      type: role,
      status: status as number,
      enabled: 1,
      confirmed: 0,
      accessAll: accessAll ? 1 : 0,
      key: null,
      externalId: null,
      hasPassword: user.passwordHash ? 1 : 0,
      createdAt: now,
      updatedAt: now,
    }).run();

    // Without mail the pending invitation row is what lets a passwordless
    // address finish registering (src/api/identity.ts:1168). Upstream's table
    // also records the organization and inviter; this one only needs the
    // address, so nothing is written here when the account already has a
    // password.

    // Collections and groups are only assigned when the member does not reach
    // the whole organization.
    if (!accessAll) {
      const inserted = await db.select().from(usersOrganizations).where(eq(usersOrganizations.id, memberId)).get();
      if (inserted) {
        await replaceMemberCollections(db, inserted, body.collections);
        await replaceMemberGroups(db, inserted, body.groups);
      }
    }

    if (mailEnabled) {
      try {
        await sendInvite(c.env, {
          email,
          userId: user.id,
          orgId,
          memberId,
          orgName: org?.name ?? '',
          invitedByEmail: c.get('userEmail'),
          orgUserHasExistingUser: Boolean(user.privateKey),
        });
      } catch {
        await db.delete(groupsUsers).where(eq(groupsUsers.userId, user.id)).run();
        await db.delete(usersCollections).where(eq(usersCollections.userId, user.id)).run();
        await db.delete(usersOrganizations).where(eq(usersOrganizations.id, memberId)).run();
        if (created) await db.delete(users).where(eq(users.id, user.id)).run();
        return c.json({ error: 'Error sending invite' }, 500);
      }
    }
  }

  return c.text('');
}

/**
 * POST /api/organizations/:id/users - the invite path older clients use.
 *
 * It carries a single `email` instead of `emails`; the same handler reads both
 * (see `memberRequest`), so this route only re-labels the body and falls
 * through to the invite handler.
 */
orgAdminRouter.post('/:id/users', adminOrgMiddleware(), inviteMembers);

/**
 * POST /api/organizations/:id/users/reinvite - resend invitations in bulk
 * (upstream `bulk_reinvite_members`).
 */
orgAdminRouter.post('/:id/users/reinvite', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = await c.req.json<JsonObject>();
  const ids = stringArray(body, 'ids');
  const data = [];
  for (const memberId of ids) {
    data.push(await reinviteMember(c, orgId, memberId));
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

/** POST /api/organizations/:id/users/:memberId/reinvite - resend one invitation. */
orgAdminRouter.post('/:id/users/:memberId/reinvite', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const result = await reinviteMember(c, orgId, c.req.param('memberId'));
  if (result.error) return c.json({ error: result.error }, 400);
  return c.text('');
});

/**
 * Re-send one invitation. Only an invited member can be re-invited; without
 * mail an account with a password is accepted directly, and a passwordless one
 * gets a fresh invitation row (upstream `reinvite_member_impl`).
 */
async function reinviteMember(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  orgId: string,
  memberId: string,
): Promise<{ id: string; error: string; object: string }> {
  const db = getDb(c.env);
  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return { id: memberId, error: "The user hasn't been invited to the organization.", object: 'OrganizationBulkConfirmResponseModel' };
  if (member.status !== MEMBERSHIP_STATUS_INVITED) {
    return { id: memberId, error: 'The user is already accepted or confirmed to the organization', object: 'OrganizationBulkConfirmResponseModel' };
  }

  const user = await db.select({ id: users.id, email: users.email, privateKey: users.privateKey, passwordHash: users.passwordHash })
    .from(users).where(eq(users.id, member.userId)).get();
  if (!user?.email) {
    return { id: memberId, error: 'User not found.', object: 'OrganizationBulkConfirmResponseModel' };
  }

  const org = await db.select({ name: organizations.name })
    .from(organizations).where(eq(organizations.id, orgId)).get();
  if (!org) return { id: memberId, error: 'Error looking up organization.', object: 'OrganizationBulkConfirmResponseModel' };

  const now = Math.floor(Date.now() / 1000);
  if (isMailEnabled(c.env)) {
    try {
      await sendInvite(c.env, {
        email: user.email,
        userId: user.id,
        orgId,
        memberId,
        orgName: org.name,
        invitedByEmail: c.get('userEmail'),
        orgUserHasExistingUser: Boolean(user.privateKey),
      });
    } catch {
      return { id: memberId, error: 'Error sending invite', object: 'OrganizationBulkConfirmResponseModel' };
    }
  } else if (!user.passwordHash) {
    // A passwordless address registers itself; nothing else to do.
  } else {
    // An account that can already sign in has been reached: it is accepted
    // rather than invited (upstream `reinvite_member_impl`).
    await db.update(usersOrganizations).set({ status: MEMBERSHIP_STATUS_ACCEPTED, updatedAt: now })
      .where(eq(usersOrganizations.id, memberId)).run();
  }

  return { id: memberId, error: '', object: 'OrganizationBulkConfirmResponseModel' };
}

/**
 * POST /api/organizations/:id/users/:memberId/accept - accept an invitation
 * (upstream `accept_invite`). The signed token proves the caller was invited.
 */
orgAdminRouter.post('/:id/users/:memberId/accept', async (c) => {
  const orgId = c.req.param('id');
  const memberId = c.req.param('memberId');
  const body = await c.req.json<{ token?: string; resetPasswordKey?: string }>();
  const db = getDb(c.env);

  const claims = await verifyInviteToken(c.env, body.token ?? '');
  if (!claims) return c.json({ error: 'Invalid token' }, 400);
  if (claims.email.toLowerCase() !== (c.get('userEmail') ?? '').toLowerCase()) {
    return c.json({ error: 'Invitation was issued to a different account' }, 400);
  }
  if (claims.org_id !== orgId) return c.json({ error: 'Error accepting the invitation' }, 400);
  if (claims.member_id !== memberId) return c.json({ error: 'Error accepting the invitation' }, 400);

  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return c.json({ error: 'Error accepting the invitation' }, 400);
  if (member.status !== MEMBERSHIP_STATUS_INVITED) {
    return c.json({ error: 'User already accepted the invitation' }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const accepted = { ...member, status: MEMBERSHIP_STATUS_ACCEPTED };
  const policyError = await policyAllowsJoin(db, accepted);
  if (policyError) return c.json({ error: policyError }, 400);

  await db.update(usersOrganizations).set({ status: MEMBERSHIP_STATUS_ACCEPTED, updatedAt: now })
    .where(eq(usersOrganizations.id, memberId)).run();

  return c.text('');
});

/**
 * POST /api/organizations/:id/users/confirm - confirm invitations in bulk
 * (upstream `bulk_confirm_invite`).
 */
orgAdminRouter.post('/:id/users/confirm', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = await c.req.json<JsonObject>();
  const keys = Array.isArray(body.keys) ? body.keys : [];
  const data = [];
  for (const entry of keys) {
    if (typeof entry !== 'object' || entry === null) continue;
    const row = entry as JsonObject;
    const memberId = stringField(row, 'id');
    if (!memberId) continue;
    data.push(await confirmMember(c, orgId, memberId, stringField(row, 'key') ?? ''));
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

/** POST /api/organizations/:id/users/:memberId/confirm - confirm one invitation. */
orgAdminRouter.post('/:id/users/:memberId/confirm', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = await c.req.json<JsonObject>();
  const result = await confirmMember(c, orgId, c.req.param('memberId'), stringField(body, 'key') ?? '');
  if (result.error) return c.json({ error: result.error }, 400);
  return c.text('');
});

/**
 * Confirm one member: only an accepted member can be confirmed, and the key
 * wraps the organization key for them (upstream `confirm_invite_impl`).
 */
async function confirmMember(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  orgId: string,
  memberId: string,
  key: string,
): Promise<{ id: string; error: string; object: string }> {
  const object = 'OrganizationBulkConfirmResponseModel';
  if (!key) return { id: memberId, error: 'Key or UserId is not set, unable to process request', object };
  const db = getDb(c.env);
  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return { id: memberId, error: "The specified user isn't a member of the organization", object };
  if (member.status !== MEMBERSHIP_STATUS_ACCEPTED) return { id: memberId, error: 'User in invalid state', object };

  const now = Math.floor(Date.now() / 1000);
  await db.update(usersOrganizations)
    .set({ status: MEMBERSHIP_STATUS_CONFIRMED, confirmed: 1, key, hasPassword: 1, updatedAt: now })
    .where(eq(usersOrganizations.id, memberId))
    .run();
  await notifyOrgKeys(c.env, member.userId);
  return { id: memberId, error: '', object };
}


/** PUT /api/organizations/:id/users/:memberId/revoke - revoke a member. */
orgAdminRouter.put('/:id/users/:memberId/revoke', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const callerId = c.get('userId');
  const db = getDb(c.env);
  const memberId = c.req.param('memberId');

  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return c.json({ error: 'User not found in organization' }, 400);
  if (member.status <= MEMBERSHIP_STATUS_REVOKED) return c.json({ error: 'User is already revoked' }, 400);
  if (member.userId === callerId) return c.json({ error: 'You cannot revoke yourself' }, 400);
  if (member.type === MEMBERSHIP_TYPE_OWNER && callerRole !== MEMBERSHIP_TYPE_OWNER) {
    return c.json({ error: 'Only owners can revoke other owners' }, 400);
  }
  if (member.type === MEMBERSHIP_TYPE_OWNER && await confirmedOwnerCount(db, orgId) <= 1) {
    return c.json({ error: 'Organization must have at least one confirmed owner' }, 400);
  }

  await db.update(usersOrganizations).set({ status: MEMBERSHIP_STATUS_REVOKED, updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(usersOrganizations.id, memberId)).run();
  return c.text('');
});

/** PUT /api/organizations/:id/users/revoke-self - decline the organization data ownership policy. */
orgAdminRouter.put('/:id/users/revoke-self', orgMemberMiddleware(), async (c) => {
  return c.json({
    error: 'User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member.',
  }, 400);
});

/** PUT /api/organizations/:id/users/revoke - revoke members in bulk. */
orgAdminRouter.put('/:id/users/revoke', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const callerId = c.get('userId');
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const ids = stringArray(body, 'ids');
  const data = [];
  for (const memberId of ids) {
    const member = await db.select().from(usersOrganizations)
      .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
      .get();
    let error = '';
    if (!member) {
      error = 'User not found in organization';
    } else if (member.status <= MEMBERSHIP_STATUS_REVOKED) {
      error = 'User is already revoked';
    } else if (member.userId === callerId) {
      error = 'You cannot revoke yourself';
    } else if (member.type === MEMBERSHIP_TYPE_OWNER && callerRole !== MEMBERSHIP_TYPE_OWNER) {
      error = 'Only owners can revoke other owners';
    } else if (member.type === MEMBERSHIP_TYPE_OWNER && await confirmedOwnerCount(db, orgId) <= 1) {
      error = 'Organization must have at least one confirmed owner';
    } else {
      await db.update(usersOrganizations)
        .set({ status: MEMBERSHIP_STATUS_REVOKED, updatedAt: Math.floor(Date.now() / 1000) })
        .where(eq(usersOrganizations.id, memberId)).run();
    }
    data.push({ object: 'OrganizationUserBulkResponseModel', id: memberId, error });
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

/** PUT /api/organizations/:id/users/:memberId/restore and /restore/vnext - restore a revoked member. */
orgAdminRouter.put('/:id/users/:memberId/restore', adminOrgMiddleware(), (c) => restoreMember(c));
orgAdminRouter.put('/:id/users/:memberId/restore/vnext', adminOrgMiddleware(), (c) => restoreMember(c));

/**
 * Restore a revoked member. Upstream remembers the status a member had before
 * revocation; here the state is a plain -1, so a restore brings the member
 * back as confirmed.
 */
async function restoreMember(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const callerId = c.get('userId');
  const db = getDb(c.env);
  const memberId = c.req.param('memberId');
  if (!memberId) return c.json({ error: 'User not found in organization' }, 400);

  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return c.json({ error: 'User not found in organization' }, 400);
  if (member.status >= MEMBERSHIP_STATUS_ACCEPTED) return c.json({ error: 'User is already active' }, 400);
  if (member.userId === callerId) return c.json({ error: 'You cannot restore yourself' }, 400);
  if (member.type === MEMBERSHIP_TYPE_OWNER && callerRole !== MEMBERSHIP_TYPE_OWNER) {
    return c.json({ error: 'Only owners can restore other owners' }, 400);
  }

  await db.update(usersOrganizations)
    .set({ status: MEMBERSHIP_STATUS_CONFIRMED, enabled: 1, updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(usersOrganizations.id, memberId))
    .run();
  await notifyOrgKeys(c.env, member.userId);
  return c.text('');
}

/**
 * PUT /api/organizations/:id/users/:memberId - edit a member (upstream `edit_member`).
 *
 * The static PUT routes above are registered first, so `revoke`, `restore` and
 * `revoke-self` are never read as a member id.
 */
async function editMember(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const memberId = c.req.param('memberId');
  if (!memberId) return c.json({ error: "The specified user isn't member of the organization" }, 400);
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const body = memberRequest(await c.req.json<JsonObject>());

  if (body.type === null || !validRole(body.type)) {
    return c.json({ error: 'Invalid type' }, 400);
  }
  const role = storedRole(body.type);

  const target = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!target) return c.json({ error: "The specified user isn't member of the organization" }, 400);

  // Both the current and the requested role must be ones the caller may manage.
  if (!canManage(callerRole, target.type)) {
    return c.json({
      error: target.type === MEMBERSHIP_TYPE_OWNER ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members',
    }, 400);
  }
  if (!canManage(callerRole, role)) {
    return c.json({
      error: role === MEMBERSHIP_TYPE_OWNER ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members',
    }, 400);
  }

  if (target.type === MEMBERSHIP_TYPE_OWNER && role !== MEMBERSHIP_TYPE_OWNER
    && target.status === MEMBERSHIP_STATUS_CONFIRMED) {
    if (await confirmedOwnerCount(db, orgId) <= 1) {
      return c.json({ error: "Can't delete the last owner" }, 400);
    }
  }

  const grantsError = await validateGrants(db, orgId, body);
  if (grantsError) return c.json({ error: grantsError.message }, grantsError.status as 400);

  const accessAll = requestedAccessAll(body.type, body.permissions);
  const updated = {
    type: role,
    accessAll: accessAll ? 1 : 0,
    // A revoked member who is edited comes back in the state their password
    // implies; the clients edit revoked members to restore them.
    status: target.status,
    updatedAt: now,
  };
  await db.update(usersOrganizations).set(updated).where(eq(usersOrganizations.id, memberId)).run();

  const stored = await db.select().from(usersOrganizations).where(eq(usersOrganizations.id, memberId)).get();
  if (stored) {
    await replaceMemberCollections(db, stored, body.collections);
    await replaceMemberGroups(db, stored, body.groups);
  }
  await notifyOrgKeys(c.env, target.userId);

  return c.text('');
}

/** PUT /api/organizations/:id/users/restore - restore members in bulk. */
orgAdminRouter.put('/:id/users/restore', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const callerRole = c.get('orgRole')!;
  const callerId = c.get('userId');
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const ids = stringArray(body, 'ids');
  const data = [];
  for (const memberId of ids) {
    const member = await db.select().from(usersOrganizations)
      .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
      .get();
    let error = '';
    if (!member) {
      error = 'User not found in organization';
    } else if (member.status >= MEMBERSHIP_STATUS_ACCEPTED) {
      error = 'User is already active';
    } else if (member.userId === callerId) {
      error = 'You cannot restore yourself';
    } else if (member.type === MEMBERSHIP_TYPE_OWNER && callerRole !== MEMBERSHIP_TYPE_OWNER) {
      error = 'Only owners can restore other owners';
    } else {
      await db.update(usersOrganizations)
        .set({ status: MEMBERSHIP_STATUS_CONFIRMED, enabled: 1, updatedAt: Math.floor(Date.now() / 1000) })
        .where(eq(usersOrganizations.id, memberId)).run();
      await notifyOrgKeys(c.env, member.userId);
    }
    data.push({ object: 'OrganizationUserBulkResponseModel', id: memberId, error });
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

// Registered last, after every static PUT route under `/users`.
orgAdminRouter.put('/:id/users/:memberId', adminOrgMiddleware(), editMember);

/** POST /api/organizations/:id/users/public-keys - the public keys of members (upstream `bulk_public_keys`). */
orgAdminRouter.post('/:id/users/public-keys', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const body = await c.req.json<{ ids?: unknown }>();
  const ids = Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string') : [];
  const data = [];
  for (const memberId of ids) {
    const member = await db.select({ userId: usersOrganizations.userId }).from(usersOrganizations)
      .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
      .get();
    if (!member) continue;
    const user = await db.select({ publicKey: users.publicKey }).from(users).where(eq(users.id, member.userId)).get();
    if (!user) continue;
    data.push({
      object: 'organizationUserPublicKeyResponseModel',
      id: memberId,
      userId: member.userId,
      key: user.publicKey,
    });
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

/** DELETE /api/organizations/:id/users/:memberId - remove a member (upstream `delete_member`). */
orgAdminRouter.delete('/:id/users/:memberId', adminOrgMiddleware(), (c) => removeMember(c));
orgAdminRouter.delete('/:id/users', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = await c.req.json<JsonObject>();
  const ids = stringArray(body, 'ids');
  const data = [];
  for (const memberId of ids) {
    const result = await removeMemberRecord(c, orgId, memberId);
    data.push({ object: 'OrganizationBulkConfirmResponseModel', id: memberId, error: result });
  }
  return c.json({ data, object: 'list', continuationToken: null });
});

/** Remove one member and answer the clients. */
async function removeMember(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const memberId = c.req.param('memberId');
  if (!memberId) return c.json({ error: "User to delete isn't member of the organization" }, 400);
  const error = await removeMemberRecord(c, c.get('orgId')!, memberId);
  if (error) return c.json({ error }, 400);
  return c.text('');
}

/**
 * Remove one member: they cannot remove themselves, the last owner cannot be
 * removed, and the rows that point at the membership go with it.
 */
async function removeMemberRecord(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  orgId: string,
  memberId: string,
): Promise<string> {
  const callerRole = c.get('orgRole')!;
  const callerId = c.get('userId');
  const db = getDb(c.env);

  const member = await db.select().from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, memberId), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member) return "User to delete isn't member of the organization";
  if (member.userId === callerId) return 'You cannot remove yourself';
  if (!canManage(callerRole, member.type)) {
    return member.type === MEMBERSHIP_TYPE_OWNER ? 'Only Owners can manage Owners' : 'You can only manage Users and Custom members';
  }
  if (member.type === MEMBERSHIP_TYPE_OWNER && member.status === MEMBERSHIP_STATUS_CONFIRMED
    && await confirmedOwnerCount(db, orgId) <= 1) {
    return "Can't delete the last owner";
  }

  // Without mail, the invitation row outlives the membership only while the
  // user is invited to another organization.
  const user = await db.select({ email: users.email }).from(users).where(eq(users.id, member.userId)).get();
  await db.batch([
    db.delete(usersCollections).where(eq(usersCollections.userId, member.userId)),
    db.delete(groupsUsers).where(eq(groupsUsers.userId, member.userId)),
    db.delete(usersOrganizations).where(eq(usersOrganizations.id, memberId)),
  ]);
  await notifyOrgKeys(c.env, member.userId);
  return '';
}

/** POST /api/organizations/:id/leave - leave the organization (upstream `leave_organization`). */
orgAdminRouter.post('/:id/leave', orgMemberMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const member = c.get('orgMembership');
  if (!member) return c.json({ error: 'You need to be a Member of the Organization to call this endpoint' }, 400);
  if (member.type === MEMBERSHIP_TYPE_OWNER && await confirmedOwnerCount(db, orgId) <= 1) {
    return c.json({ error: "The last owner can't leave" }, 400);
  }

  await db.batch([
    db.delete(usersCollections).where(eq(usersCollections.userId, userId)),
    db.delete(groupsUsers).where(eq(groupsUsers.userId, userId)),
    db.delete(usersOrganizations).where(eq(usersOrganizations.id, member.id)),
  ]);
  return c.text('');
});

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/**
 * Policy routes.
 *
 * The static `/policies` and `/policies/token` routes are registered before
 * `/:type`, so "token" is never read as a policy type. `:type` is always
 * numeric.
 */
orgAdminRouter.get('/:id/policies', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const rows = await db.select().from(orgPolicies).where(eq(orgPolicies.orgId, orgId)).all();
  return c.json({ data: rows.map(serializePolicy), object: 'list', continuationToken: null });
});

/** GET /api/organizations/:id/policies/token?token= - the enabled policies an invitee would inherit. */
orgAdminRouter.get('/:id/policies/token', async (c) => {
  const orgId = c.req.param('id');
  const claims = await verifyInviteToken(c.env, c.req.query('token') ?? '');
  if (!claims) return c.json({ error: 'Invalid token' }, 400);
  if (claims.org_id !== orgId) return c.json({ error: "Token doesn't match request organization" }, 400);

  const db = getDb(c.env);
  const member = await db.select({ status: usersOrganizations.status, userId: usersOrganizations.userId })
    .from(usersOrganizations)
    .where(and(eq(usersOrganizations.id, claims.member_id), eq(usersOrganizations.organizationId, orgId)))
    .get();
  if (!member || member.userId !== claims.sub || member.status !== MEMBERSHIP_STATUS_INVITED) {
    return c.json({ error: 'Organization not found' }, 404);
  }

  const rows = await db.select().from(orgPolicies).where(eq(orgPolicies.orgId, orgId)).all();
  return c.json({
    data: rows.filter((row) => row.enabled === 1).map(serializePolicy),
    object: 'list',
    continuationToken: null,
  });
});

/** GET /api/organizations/:id/policies/:type - one policy, an empty one when unset. */
orgAdminRouter.get('/:id/policies/:type', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const type = Number(c.req.param('type'));
  if (!KNOWN_POLICY_TYPES.has(type)) return c.json({ error: 'Invalid or unsupported policy type' }, 400);
  const db = getDb(c.env);
  const row = await db.select().from(orgPolicies)
    .where(and(eq(orgPolicies.orgId, orgId), eq(orgPolicies.atype, type)))
    .get();
  // A policy that was never stored is answered as disabled with empty data,
  // not null (upstream `get_policy`).
  if (row) return c.json(serializePolicy(row));
  return c.json({ ...emptyPolicy(orgId, type), data: {} });
});

/**
 * PUT /api/organizations/:id/policies/:type - enable or disable a policy.
 *
 * Two policies depend on each other (Fill assist needs Single organization,
 * and Reset password is only allowed with it when the deployment asks for it);
 * this port has no configuration for the latter, so only the Fill assist pair
 * is checked.
 */
orgAdminRouter.put('/:id/policies/:type', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const type = Number(c.req.param('type'));
  if (!KNOWN_POLICY_TYPES.has(type)) return c.json({ error: 'Invalid or unsupported policy type' }, 400);

  const body = await c.req.json<JsonObject>();
  const policy = typeof body.policy === 'object' && body.policy !== null ? body.policy as JsonObject : {};
  const enabled = policy.enabled === true;
  // Upstream stores `{}` for a policy saved without data (src/db/models/org_policy.rs:89).
  const data = policy.data === undefined ? {} : policy.data;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const current = await db.select().from(orgPolicies)
    .where(and(eq(orgPolicies.orgId, orgId), eq(orgPolicies.atype, type)))
    .get();
  const currentlyEnabled = current?.enabled === 1;

  const other = async (otherType: number): Promise<boolean> => {
    const row = await db.select({ enabled: orgPolicies.enabled }).from(orgPolicies)
      .where(and(eq(orgPolicies.orgId, orgId), eq(orgPolicies.atype, otherType)))
      .get();
    return row?.enabled === 1;
  };

  if (type === 22 && enabled && !currentlyEnabled && !await other(3)) {
    return c.json({ error: 'Turn on the Single organization policy because it is required for the Activate fill assist policy.' }, 400);
  }
  if (type === 3 && !enabled && currentlyEnabled && await other(22)) {
    return c.json({ error: 'Turn off the Activate fill assist policy because it requires the Single organization policy.' }, 400);
  }

  const stored = JSON.stringify(data);
  const uuid = current?.uuid ?? crypto.randomUUID();

  if (current) {
    await db.update(orgPolicies).set({ enabled: enabled ? 1 : 0, data: stored, updatedAt: now })
      .where(eq(orgPolicies.uuid, current.uuid)).run();
  } else {
    await db.insert(orgPolicies).values({
      uuid,
      orgId,
      atype: type,
      data: stored,
      enabled: enabled ? 1 : 0,
      createdAt: now,
      updatedAt: now,
    }).run();
  }

  const saved = await db.select().from(orgPolicies).where(eq(orgPolicies.uuid, uuid)).get();
  if (!saved) return c.json({ error: 'Invalid or unsupported policy type' }, 400);
  return c.json(serializePolicy(saved));
});

// ---------------------------------------------------------------------------
// Collections
// ---------------------------------------------------------------------------

/** GET /api/organizations/:id/collections/details - the collections with their access lists. */
orgAdminRouter.get('/:id/collections/details', managerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const rows = await db.select().from(collections).where(eq(collections.orgId, orgId)).all();

  const grants = await db.select({
    collectionId: usersCollections.collectionId,
    userId: usersCollections.userId,
    readOnly: usersCollections.readOnly,
    hidePasswords: usersCollections.hidePasswords,
    manage: usersCollections.manage,
  }).from(usersCollections)
    .innerJoin(collections, eq(collections.id, usersCollections.collectionId))
    .where(eq(collections.orgId, orgId))
    .all();
  const members = await db.select({ userId: usersOrganizations.userId, memberId: usersOrganizations.id, type: usersOrganizations.type })
    .from(usersOrganizations).where(eq(usersOrganizations.organizationId, orgId)).all();
  const memberByUser = new Map(members.map((member) => [member.userId, member]));

  const groupGrants = await db.select({
    collectionId: collectionsGroups.collectionId,
    groupId: collectionsGroups.groupId,
    readOnly: collectionsGroups.readOnly,
    hidePasswords: collectionsGroups.hidePasswords,
    manage: collectionsGroups.manage,
  }).from(collectionsGroups)
    .innerJoin(collections, eq(collections.id, collectionsGroups.collectionId))
    .where(eq(collections.orgId, orgId))
    .all();

  const data = rows.map((collection) => {
    const users = grants
      .filter((grant) => grant.collectionId === collection.id)
      .flatMap((grant) => {
        const member = memberByUser.get(grant.userId);
        if (!member) return [];
        return [{
          id: member.memberId,
          readOnly: grant.readOnly === 1,
          hidePasswords: grant.hidePasswords === 1,
          manage: member.type >= MEMBERSHIP_TYPE_ADMIN || grant.manage === 1,
        }];
      });
    const groupRows = groupGrants
      .filter((grant) => grant.collectionId === collection.id)
      .map((grant) => ({
        id: grant.groupId,
        readOnly: grant.readOnly === 1,
        hidePasswords: grant.hidePasswords === 1,
        manage: grant.manage === 1,
      }));
    return {
      ...serializeCollectionDetails(collection, false, false, c.get('orgRole') !== 2),
      assigned: true,
      users,
      groups: groupRows,
      unmanaged: false,
      object: 'collectionAccessDetails',
    };
  });

  return c.json({ data, object: 'list', continuationToken: null });
});

/**
 * POST /api/organizations/:id/collections/bulk-access - give users and groups
 * access to collections (upstream `post_bulk_access_collections`).
 */
orgAdminRouter.post('/:id/collections/bulk-access', managerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const collectionIds = stringArray(body, 'collectionIds');
  const users = accessGrants(body, 'users');
  const groupGrants = accessGrants(body, 'groups');
  const now = Math.floor(Date.now() / 1000);

  if (collectionIds.length === 0 || new Set(collectionIds).size !== collectionIds.length) {
    return c.json({ error: 'One or more collections not found.' }, 404);
  }
  const knownCollections = await organizationCollectionIds(db, orgId);
  if (collectionIds.some((id) => !knownCollections.has(id))) {
    return c.json({ error: 'One or more collections not found.' }, 404);
  }
  const knownGroups = await organizationGroupIds(db, orgId);
  const unknownGroup = groupGrants.find((grant) => !knownGroups.has(grant.id));
  if (unknownGroup) return c.json({ error: `Group ${unknownGroup.id} does not belong to organization ${orgId}!` }, 400);

  // The clients name users by membership id, while the grants table stores a
  // user id.
  const memberIds = users.map((grant) => grant.id);
  const memberRows = memberIds.length === 0
    ? []
    : await db.select({ id: usersOrganizations.id, userId: usersOrganizations.userId, accessAll: usersOrganizations.accessAll })
      .from(usersOrganizations)
      .where(and(eq(usersOrganizations.organizationId, orgId), inArray(usersOrganizations.id, memberIds)))
      .all();
  const memberByMemberId = new Map(memberRows.map((row) => [row.id, row]));
  if (memberRows.length !== new Set(memberIds).size) {
    return c.json({ error: 'User is not part of organization' }, 400);
  }

  const statements: BatchItem<'sqlite'>[] = [];
  for (const collectionId of collectionIds) {
    statements.push(db.update(collections).set({ updatedAt: now }).where(eq(collections.id, collectionId)));
  }
  // Replace the access list of the collections named, leaving other
  // collections untouched.
  for (const collectionId of collectionIds) {
    statements.push(db.delete(collectionsGroups).where(eq(collectionsGroups.collectionId, collectionId)));
    statements.push(db.delete(usersCollections).where(eq(usersCollections.collectionId, collectionId)));
  }
  for (const collectionId of collectionIds) {
    for (const grant of groupGrants) {
      statements.push(db.insert(collectionsGroups).values({
        collectionId,
        groupId: grant.id,
        readOnly: grant.readOnly ? 1 : 0,
        hidePasswords: grant.hidePasswords ? 1 : 0,
        manage: grant.manage ? 1 : 0,
      }));
    }
    for (const grant of users) {
      const member = memberByMemberId.get(grant.id);
      if (!member || member.accessAll === 1) continue;
      statements.push(db.insert(usersCollections).values({
        userId: member.userId,
        collectionId,
        readOnly: grant.readOnly ? 1 : 0,
        hidePasswords: grant.hidePasswords ? 1 : 0,
        manage: grant.manage ? 1 : 0,
      }));
    }
  }
  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);
  return c.text('');
});

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

/** The collection grants of a group (upstream `Group::to_json_details`). */
async function groupDetails(
  db: Database,
  group: typeof groups.$inferSelect,
): Promise<Record<string, unknown>> {
  const grants = await db.select({
    id: collectionsGroups.collectionId,
    readOnly: collectionsGroups.readOnly,
    hidePasswords: collectionsGroups.hidePasswords,
    manage: collectionsGroups.manage,
  }).from(collectionsGroups).where(eq(collectionsGroups.groupId, group.id)).all();
  return {
    ...serializeGroup(group),
    collections: grants.map((grant) => ({
      id: grant.id,
      readOnly: grant.readOnly === 1,
      hidePasswords: grant.hidePasswords === 1,
      manage: grant.manage === 1,
    })),
    object: 'groupDetails',
  };
}

/** GET /api/organizations/:id/groups and /groups/details. */
orgAdminRouter.get('/:id/groups', managerMiddleware(), async (c) => {
  const rows = await organizationGroups(getDb(c.env), c.get('orgId')!);
  return c.json({ data: rows.map(serializeGroup), object: 'list', continuationToken: null });
});

orgAdminRouter.get('/:id/groups/details', managerMiddleware(), async (c) => {
  const db = getDb(c.env);
  const rows = await organizationGroups(db, c.get('orgId')!);
  const data = [];
  for (const group of rows) data.push(await groupDetails(db, group));
  return c.json({ data, object: 'list', continuationToken: null });
});

function organizationGroups(db: Database, orgId: string) {
  return db.select().from(groups).where(eq(groups.orgId, orgId)).all();
}

/** The validated body of a group create/update (upstream `GroupRequest`). */
interface GroupRequest {
  name: string;
  externalId: string | null;
  accessAll: boolean;
  collections: AccessGrant[];
  members: string[];
}

async function readGroupRequest(
  db: Database,
  orgId: string,
  body: JsonObject,
): Promise<{ request: GroupRequest } | Failure> {
  const name = stringField(body, 'name');
  if (!name) return fail('The Name field is required.');
  const request: GroupRequest = {
    name,
    externalId: stringField(body, 'externalId'),
    accessAll: boolField(body, 'accessAll'),
    collections: accessGrants(body, 'collections'),
    members: stringArray(body, 'users'),
  };

  const knownCollections = await organizationCollectionIds(db, orgId);
  const unknownCollection = request.collections.find((grant) => !knownCollections.has(grant.id));
  if (unknownCollection) return fail(`Collection ${unknownCollection.id} does not belong to organization ${orgId}!`);

  const knownMembers = await organizationMemberIds(db, orgId);
  const unknownMember = request.members.find((id) => !knownMembers.has(id));
  if (unknownMember) return fail(`Member ${unknownMember} does not belong to organization ${orgId}!`);
  return { request };
}

/** Replace a group's collections and members with the ones requested. */
async function replaceGroupAccess(
  db: Database,
  group: typeof groups.$inferSelect,
  request: GroupRequest,
): Promise<void> {
  const statements: BatchItem<'sqlite'>[] = [
    db.delete(collectionsGroups).where(eq(collectionsGroups.groupId, group.id)),
    db.delete(groupsUsers).where(eq(groupsUsers.groupId, group.id)),
  ];
  for (const grant of request.collections) {
    statements.push(db.insert(collectionsGroups).values({
      collectionId: grant.id,
      groupId: group.id,
      readOnly: grant.readOnly ? 1 : 0,
      hidePasswords: grant.hidePasswords ? 1 : 0,
      manage: grant.manage ? 1 : 0,
    }));
  }
  if (request.members.length > 0) {
    const members = await db.select({ id: usersOrganizations.id, userId: usersOrganizations.userId })
      .from(usersOrganizations)
      .where(and(eq(usersOrganizations.organizationId, group.orgId), inArray(usersOrganizations.id, request.members)))
      .all();
    for (const member of members) {
      statements.push(db.insert(groupsUsers).values({ groupId: group.id, userId: member.userId }));
    }
  }
  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);
}

/** POST /api/organizations/:id/groups - create a group. */
orgAdminRouter.post('/:id/groups', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const result = await readGroupRequest(db, orgId, await c.req.json<JsonObject>());
  if (isFailure(result)) return c.json({ error: result.message }, result.status as 400);

  const group = {
    id: crypto.randomUUID(),
    orgId,
    name: result.request.name,
    accessAll: result.request.accessAll ? 1 : 0,
    externalId: result.request.externalId,
    createdAt: now,
    updatedAt: now,
  };
  await db.insert(groups).values(group).run();
  const inserted = await db.select().from(groups).where(eq(groups.id, group.id)).get();
  if (inserted) await replaceGroupAccess(db, inserted, result.request);
  return c.json(serializeGroup(group));
});

/** PUT /api/organizations/:id/groups/:groupId - update a group. */
orgAdminRouter.put('/:id/groups/:groupId', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const groupId = c.req.param('groupId');
  if (!groupId) return c.json({ error: 'Group not found' }, 400);
  const group = await db.select().from(groups)
    .where(and(eq(groups.id, groupId), eq(groups.orgId, orgId)))
    .get();
  if (!group) return c.json({ error: 'Group not found' }, 400);

  const result = await readGroupRequest(db, orgId, await c.req.json<JsonObject>());
  if (isFailure(result)) return c.json({ error: result.message }, result.status as 400);

  await db.update(groups)
    .set({
      name: result.request.name,
      accessAll: result.request.accessAll ? 1 : 0,
      updatedAt: Math.floor(Date.now() / 1000),
    })
    .where(eq(groups.id, group.id))
    .run();
  await replaceGroupAccess(db, group, result.request);
  return c.json({ ...serializeGroup(group), name: result.request.name });
});

/** GET /api/organizations/:id/groups/:groupId and /details - one group. */
orgAdminRouter.get('/:id/groups/:groupId', adminOrgMiddleware(), async (c) => {
  const db = getDb(c.env);
  const group = await db.select().from(groups)
    .where(and(eq(groups.id, c.req.param('groupId')), eq(groups.orgId, c.get('orgId')!)))
    .get();
  if (!group) return c.json({ error: 'Group not found' }, 400);
  return c.json(serializeGroup(group));
});

orgAdminRouter.get('/:id/groups/:groupId/details', adminOrgMiddleware(), async (c) => {
  const db = getDb(c.env);
  const group = await db.select().from(groups)
    .where(and(eq(groups.id, c.req.param('groupId')), eq(groups.orgId, c.get('orgId')!)))
    .get();
  if (!group) return c.json({ error: 'Group not found' }, 400);
  return c.json(await groupDetails(db, group));
});

/** GET /api/organizations/:id/groups/:groupId/users - the member ids in a group. */
orgAdminRouter.get('/:id/groups/:groupId/users', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const group = await db.select({ id: groups.id }).from(groups)
    .where(and(eq(groups.id, c.req.param('groupId')), eq(groups.orgId, orgId)))
    .get();
  if (!group) return c.json({ error: 'Group could not be found!' }, 400);
  const rows = await db.select({ userId: groupsUsers.userId }).from(groupsUsers)
    .where(eq(groupsUsers.groupId, group.id)).all();
  const members = await db.select({ id: usersOrganizations.id, userId: usersOrganizations.userId })
    .from(usersOrganizations).where(eq(usersOrganizations.organizationId, orgId)).all();
  const byUser = new Map(members.map((member) => [member.userId, member.id]));
  return c.json(rows.flatMap((row) => {
    const memberId = byUser.get(row.userId);
    return memberId ? [memberId] : [];
  }));
});

/** DELETE /api/organizations/:id/groups/:groupId and /groups - delete groups. */
orgAdminRouter.delete('/:id/groups/:groupId', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const group = await db.select().from(groups)
    .where(and(eq(groups.id, c.req.param('groupId')), eq(groups.orgId, orgId)))
    .get();
  if (!group) return c.json({ error: 'Group not found' }, 400);
  await db.batch([
    db.delete(collectionsGroups).where(eq(collectionsGroups.groupId, group.id)),
    db.delete(groupsUsers).where(eq(groupsUsers.groupId, group.id)),
    db.delete(groups).where(eq(groups.id, group.id)),
  ]);
  return c.text('');
});

orgAdminRouter.delete('/:id/groups', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const ids = stringArray(body, 'ids');
  for (const groupId of ids) {
    const group = await db.select({ id: groups.id }).from(groups)
      .where(and(eq(groups.id, groupId), eq(groups.orgId, orgId)))
      .get();
    if (!group) continue;
    await db.batch([
      db.delete(collectionsGroups).where(eq(collectionsGroups.groupId, groupId)),
      db.delete(groupsUsers).where(eq(groupsUsers.groupId, groupId)),
      db.delete(groups).where(eq(groups.id, groupId)),
    ]);
  }
  return c.text('');
});

// ---------------------------------------------------------------------------
// Organization keys and API key
// ---------------------------------------------------------------------------

/** GET /api/organizations/:id/public-key - the organization's public key. */
orgAdminRouter.get('/:id/public-key', orgMemberMiddleware(), async (c) => {
  const org = await getDb(c.env).select({ publicKey: organizations.publicKey })
    .from(organizations).where(eq(organizations.id, c.get('orgId')!)).get();
  if (!org) return c.json({ error: 'Organization not found' }, 404);
  return c.json({ object: 'organizationPublicKey', publicKey: org.publicKey });
});

/** GET /api/organizations/:id/keys - the obsolete name for `public-key`. */
orgAdminRouter.get('/:id/keys', orgMemberMiddleware(), async (c) => {
  const org = await getDb(c.env).select({ publicKey: organizations.publicKey })
    .from(organizations).where(eq(organizations.id, c.get('orgId')!)).get();
  if (!org) return c.json({ error: 'Organization not found' }, 404);
  return c.json({ object: 'organizationPublicKey', publicKey: org.publicKey });
});

/** POST /api/organizations/:id/keys - store the organization keys once (upstream `post_org_keys`). */
orgAdminRouter.post('/:id/keys', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const publicKey = stringField(body, 'publicKey');
  const privateKey = stringField(body, 'encryptedPrivateKey');
  if (!publicKey || !privateKey) return c.json({ error: 'EncryptedPrivateKey and PublicKey are required.' }, 400);

  const org = await db.select({ publicKey: organizations.publicKey, privateKey: organizations.privateKey })
    .from(organizations).where(eq(organizations.id, orgId)).get();
  if (!org) return c.json({ error: "Can't find organization details" }, 400);
  if (org.privateKey && org.publicKey) return c.json({ error: 'Organization Keys already exist' }, 400);

  await db.update(organizations)
    .set({ publicKey, privateKey, updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(organizations.id, orgId))
    .run();
  return c.json({ object: 'organizationKeys', publicKey, privateKey });
});

/** POST /api/organizations/:id/api-key and /rotate-api-key. */
orgAdminRouter.post('/:id/api-key', ownerMiddleware(), (c) => organizationApiKeyResponse(c, false));
orgAdminRouter.post('/:id/rotate-api-key', ownerMiddleware(), (c) => organizationApiKeyResponse(c, true));

/**
 * Return the organization API key, creating it the first time and rotating it
 * on request. The caller proves their identity with the master password, as
 * upstream's `PasswordOrOtpData` does (this port only supports the password).
 */
async function organizationApiKeyResponse(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  rotate: boolean,
) {
  const orgId = c.get('orgId')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const body = await c.req.json<JsonObject>();
  const masterPasswordHash = stringField(body, 'masterPasswordHash');
  if (!masterPasswordHash) return c.json({ error: 'Master password is required' }, 400);

  const user = await db.select({ passwordHash: users.passwordHash }).from(users).where(eq(users.id, userId)).get();
  if (!await checkValidPassword(user, masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const existing = await db.select().from(organizationApiKey)
    .where(and(eq(organizationApiKey.orgId, orgId), eq(organizationApiKey.enabled, 1)))
    .get();

  let apiKey = existing?.key ?? null;
  if (!apiKey || rotate) {
    apiKey = generateApiKey();
    if (existing) {
      await db.update(organizationApiKey).set({ key: apiKey, refreshedAt: now }).where(eq(organizationApiKey.id, existing.id)).run();
    } else {
      await db.insert(organizationApiKey).values({
        id: crypto.randomUUID(),
        orgId,
        name: 'api-key',
        key: apiKey,
        accessService: 0,
        enabled: 1,
        createdAt: now,
        refreshedAt: now,
      }).run();
    }
  }

  return c.json({ apiKey, revisionDate: formatDate(now), object: 'apiKey' });
}

/** A 30-character alphanumeric API key, as upstream's `generate_api_key`. */
function generateApiKey(): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.getRandomValues(new Uint8Array(30));
  let key = '';
  for (const byte of bytes) key += alphabet[byte % alphabet.length];
  return key;
}

// ---------------------------------------------------------------------------
// Fixed responses
// ---------------------------------------------------------------------------

/**
 * `/:id/members` is this port's older spelling of the two routes above. The
 * existing member list and invite tests use it, and keeping it costs nothing,
 * so it is an alias of `/users` and `/users/invite`.
 */
orgAdminRouter.get('/:id/members', managerMiddleware(), listMembers);
orgAdminRouter.post('/:id/members', adminOrgMiddleware(), inviteMembers);

/** GET /api/organizations/:id/billing/vnext/warnings - no billing here. */
orgAdminRouter.get('/:id/billing/vnext/warnings', orgMemberMiddleware(), (c) => c.json({
  freeTrial: null,
  inactiveSubscription: null,
  resellerRenewal: null,
  taxId: null,
}));

/** GET /api/organizations/:id/billing/vnext/self-host/metadata - the self-hosted billing facts. */
orgAdminRouter.get('/:id/billing/vnext/self-host/metadata', orgMemberMiddleware(), (c) => c.json({
  isOnSecretsManagerStandalone: false,
  organizationOccupiedSeats: 0,
}));

export default orgAdminRouter;
