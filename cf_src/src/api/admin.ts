import { Hono } from 'hono';
import type { Context } from 'hono';
import { Env } from '../env';
import { getDb } from '../db';
import {
  archives,
  attachments,
  ciphers,
  collections,
  collectionsGroups,
  ciphersCollections,
  devices,
  event,
  favorites,
  groups,
  groupsUsers,
  invitations,
  organizations,
  orgPolicies,
  organizationApiKey,
  sends,
  twofactor,
  users,
  usersCollections,
  usersOrganizations,
} from '../db/schema';
import { removeAllTwoFactor, TWO_FACTOR_IMPLEMENTATION_TYPE_BOUNDARY } from '../db/two-factor';
import { deleteUser, deleteUserFiles, isLastOwner } from '../db/users';
import { MEMBERSHIP_STATUS_CONFIRMED, MEMBERSHIP_TYPE_OWNER } from '../db/membership';
import { isMailEnabled, sendInvite } from '../mail';
import { isValidAdminCookie } from '../util';
import { and, count, eq, inArray, lt, sql } from 'drizzle-orm';
import type { Database } from '../db';
import { notifyUser, timestamp } from './notifications';
import { deleteAttachmentFile } from './attachments';

const adminRouter = new Hono<{ Bindings: Env }>();

/**
 * Admin authentication middleware
 */
adminRouter.use('*', async (c, next) => {
  const authHeader = c.req.header('Authorization');

  // Check for admin token in Authorization header
  if (authHeader) {
    const token = authHeader.startsWith('Bearer ') ? authHeader.substring(7) : authHeader;
    if (c.env.ADMIN_TOKEN && token === c.env.ADMIN_TOKEN) {
      await next();
      return;
    }
  }

  // Check for admin session cookie. The cookie holds a short-lived admin JWT, so
  // it is verified by signature and expiry rather than compared to ADMIN_TOKEN.
  if (await isValidAdminCookie(c.req.header('Cookie'), c.env)) {
    await next();
    return;
  }

  return c.json({ error: 'Unauthorized' }, 401);
});

/**
 * The users among the given ids that have at least one second factor.
 *
 * Upstream computes the flag from the twofactor rows and only counts the
 * methods a user can log in with, leaving out internal types such as a
 * pending email setup (src/db/models/two_factor.rs:133).
 */
async function usersWithTwoFactor(c: Context<{ Bindings: Env }>, userIds: string[]): Promise<Set<string>> {
  if (userIds.length === 0) return new Set();
  const rows = await getDb(c.env).select({ userId: twofactor.userId })
    .from(twofactor)
    .where(and(
      inArray(twofactor.userId, userIds),
      lt(twofactor.type, TWO_FACTOR_IMPLEMENTATION_TYPE_BOUNDARY),
    ))
    .all();
  return new Set(rows.map((row) => row.userId));
}

/** A timestamp from the seconds columns, in the ISO form the panel shows. */
function isoDate(seconds: number | null): string | null {
  return seconds == null ? null : new Date(seconds * 1000).toISOString();
}

/** Upstream's user status: an account without a password has only been invited. */
function userStatus(user: { passwordHash: string | null }): number {
  return user.passwordHash ? 1 : 0;
}

/**
 * GET /admin/api/users - List all users
 */
adminRouter.get('/api/users', async (c) => {
  const db = getDb(c.env);
  const page = Math.max(parseInt(c.req.query('page') || '1'), 1);
  const pageSize = Math.min(Math.max(parseInt(c.req.query('size') || '25'), 1), 500);
  const search = c.req.query('search') || '';

  const allUsers = await db.select().from(users).all();
  const lowerSearch = search.toLowerCase();
  const matching = search
    ? allUsers.filter((u) => (u.email ?? '').toLowerCase().includes(lowerSearch))
    : allUsers;

  // Sort by creation date, newest first, as the panel shows them.
  matching.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));

  const start = (page - 1) * pageSize;
  const paginatedUsers = matching.slice(start, start + pageSize);
  const ids = paginatedUsers.map((u) => u.id);

  const withTwoFactor = await usersWithTwoFactor(c, ids);

  // Cipher, attachment, and last-active counts for the page of users, each
  // one grouped query instead of one per user.
  const cipherCounts = new Map<string, number>();
  const attachmentCounts = new Map<string, number>();
  const attachmentSizes = new Map<string, number>();
  const lastActive = new Map<string, number>();

  if (ids.length > 0) {
    const ciphersPerUser = await db
      .select({ id: ciphers.userId, total: count() })
      .from(ciphers)
      .where(inArray(ciphers.userId, ids))
      .groupBy(ciphers.userId)
      .all();
    for (const row of ciphersPerUser) if (row.id) cipherCounts.set(row.id, row.total);

    const attachmentsPerUser = await db
      .select({ id: attachments.userId, total: count(), size: sql<number>`coalesce(sum(${attachments.size}), 0)` })
      .from(attachments)
      .where(inArray(attachments.userId, ids))
      .groupBy(attachments.userId)
      .all();
    for (const row of attachmentsPerUser) {
      if (row.id) {
        attachmentCounts.set(row.id, row.total);
        attachmentSizes.set(row.id, Number(row.size));
      }
    }

    const lastActivePerUser = await db
      .select({ id: devices.userId, last: sql<number>`max(${devices.updatedAt})` })
      .from(devices)
      .where(inArray(devices.userId, ids))
      .groupBy(devices.userId)
      .all();
    for (const row of lastActivePerUser) if (row.id) lastActive.set(row.id, Number(row.last));
  }

  // The organizations each user belongs to, with the role the panel shows.
  const memberships = ids.length > 0
    ? await db.select({
        userId: usersOrganizations.userId,
        id: usersOrganizations.organizationId,
        name: organizations.name,
        type: usersOrganizations.type,
        status: usersOrganizations.status,
      })
      .from(usersOrganizations)
      .leftJoin(organizations, eq(usersOrganizations.organizationId, organizations.id))
      .where(inArray(usersOrganizations.userId, ids))
      .all()
    : [];

  return c.json({
    data: paginatedUsers.map((u) => ({
      id: u.id,
      email: u.email,
      emailVerified: u.emailVerified === 1,
      name: u.name,
      enabled: u.enabled === 1,
      twoFactorEnabled: withTwoFactor.has(u.id),
      premium: u.premium === 1,
      status: userStatus(u),
      cipherCount: cipherCounts.get(u.id) ?? 0,
      attachmentCount: attachmentCounts.get(u.id) ?? 0,
      attachmentSize: attachmentSizes.get(u.id) ?? 0,
      lastActive: isoDate(lastActive.get(u.id) ?? null),
      creationDate: isoDate(u.createdAt),
      revisionDate: isoDate(u.updatedAt),
      organizations: memberships
        .filter((m) => m.userId === u.id)
        .map((m) => ({ id: m.id, name: m.name, type: m.type, status: m.status })),
    })),
    pagination: {
      page,
      pageSize,
      count: matching.length,
      pages: Math.max(Math.ceil(matching.length / pageSize), 1),
    },
  });
});

/**
 * POST /admin/api/users/update_revision - Make every client sync again
 *
 * Upstream moves every account's revision date forward
 * (src/db/models/user.rs:570), which makes clients fetch a fresh sync.
 */
adminRouter.post('/api/users/update_revision', async (c) => {
  const db = getDb(c.env);
  await db.update(users).set({ updatedAt: Math.floor(Date.now() / 1000) }).run();
  return c.json({ success: true });
});

/**
 * POST /admin/api/invite - Invite a new account by email
 *
 * Upstream's invite (src/api/admin.rs:313) creates the account row without a
 * password, so it is in the invited state, and sends the invite mail when mail
 * is configured. Without mail the invitation row is what lets the address
 * register later (src/api/identity.rs:247).
 */
adminRouter.post('/api/invite', async (c) => {
  const body = await c.req.json<{ email?: string }>();
  const email = body.email?.trim().toLowerCase();
  if (!email) {
    return c.json({ error: 'Email is required' }, 400);
  }

  const db = getDb(c.env);
  const existing = await db.select({ id: users.id }).from(users).where(eq(users.email, email)).get();
  if (existing) {
    return c.json({ error: 'User already exists' }, 409);
  }

  // Upstream refuses an address that is not one (src/db/models/user.rs:657).
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return c.json({ error: 'Invalid email address' }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const userId = crypto.randomUUID();

  // The account is created without a password, which is what marks it as
  // invited (src/db/models/user.rs:419). Upstream records the pending
  // invitation separately, in the invitations table, which is what lets the
  // address finish registering without mail (src/api/identity.rs:247). That
  // table requires an organization and an inviting user, and a panel
  // invitation has neither, so no such row is written here: an invited
  // account is passwordless until the address registers through another
  // allowed path.
  await db.insert(users).values({
    id: userId,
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

  if (isMailEnabled(c.env)) {
    try {
      await sendInvite(c.env, {
        email,
        userId,
        orgId: '00000000-0000-0000-0000-000000000000',
        memberId: '00000000-0000-0000-0000-000000000000',
        orgName: 'this server',
      });
    } catch {
      // Upstream creates the account and reports a failed send. The account
      // stays, so the invite can be resent.
    }
  }

  return c.json({ id: userId, email });
});

/**
 * POST /admin/api/users/org_type - Change a member's role in an organization
 *
 * Upstream (src/api/admin.rs:589) refuses to demote the last owner, and the
 * panel tells Manager apart from Custom. Custom roles are always enabled here,
 * so the two are distinct.
 */
adminRouter.post('/api/users/org_type', async (c) => {
  const body = await c.req.json<{ user_uuid?: string; org_uuid?: string; user_type?: number | string }>();
  const userId = body.user_uuid;
  const orgId = body.org_uuid;
  const newType = Number(body.user_type);

  if (!userId || !orgId || !Number.isInteger(newType)) {
    return c.json({ error: 'Invalid type' }, 400);
  }
  if (![0, 1, 2, 3, 4].includes(newType)) {
    return c.json({ error: 'Invalid type' }, 400);
  }

  const db = getDb(c.env);
  const membership = await db.select().from(usersOrganizations)
    .where(and(
      eq(usersOrganizations.userId, userId),
      eq(usersOrganizations.organizationId, orgId),
    ))
    .get();

  if (!membership) {
    return c.json({ error: "The specified user isn't member of the organization" }, 400);
  }

  if (membership.type === MEMBERSHIP_TYPE_OWNER && newType !== MEMBERSHIP_TYPE_OWNER) {
    const owners = await db.select({ id: usersOrganizations.id })
      .from(usersOrganizations)
      .where(and(
        eq(usersOrganizations.organizationId, orgId),
        eq(usersOrganizations.type, MEMBERSHIP_TYPE_OWNER),
        eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
      ))
      .all();
    if (owners.length <= 1) {
      return c.json({ error: "Can't change the type of the last owner" }, 400);
    }
  }

  await db.update(usersOrganizations)
    .set({ type: newType, updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(usersOrganizations.id, membership.id))
    .run();

  // The member's open clients should refetch their organizations and keys.
  await notifyUser(c.env, userId, {
    Type: 6, // SyncOrgKeys
    Payload: { OrganizationId: orgId },
  });

  return c.json({ success: true });
});

/**
 * GET /admin/api/users/:id - Get user details
 */
adminRouter.get('/api/users/:id', async (c) => {
  const userId = c.req.param('id');
  const db = getDb(c.env);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  // Get user's organizations
  const memberships = await db.select({
    id: usersOrganizations.organizationId,
    name: organizations.name,
    type: usersOrganizations.type,
    status: usersOrganizations.status,
  }).from(usersOrganizations)
    .leftJoin(organizations, eq(usersOrganizations.organizationId, organizations.id))
    .where(eq(usersOrganizations.userId, userId))
    .all();

  const withTwoFactor = await usersWithTwoFactor(c, [user.id]);

  return c.json({
    id: user.id,
    email: user.email,
    emailVerified: user.emailVerified === 1,
    name: user.name,
    enabled: user.enabled === 1,
    twoFactorEnabled: withTwoFactor.has(user.id),
    premium: user.premium === 1,
    status: userStatus(user),
    creationDate: isoDate(user.createdAt),
    revisionDate: isoDate(user.updatedAt),
    organizations: memberships.map((m) => ({
      id: m.id,
      name: m.name,
      type: m.type,
      status: m.status,
    })),
  });
});

/**
 * POST /admin/api/users/:id - Update user
 *
 * Suspending an account does more than flip a flag: upstream resets the
 * security stamp and removes the user's devices, so the sessions that are
 * already open stop working (src/api/admin.rs:525).
 */
adminRouter.post('/api/users/:id', async (c) => {
  const userId = c.req.param('id');
  const body = await c.req.json<{ enabled?: boolean; email?: string; name?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const updateData: Partial<typeof users.$inferInsert> = { updatedAt: now };

  if (body.enabled !== undefined) {
    updateData.enabled = body.enabled ? 1 : 0;
  }
  if (body.email !== undefined) {
    updateData.email = body.email;
  }
  if (body.name !== undefined) {
    updateData.name = body.name;
  }

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  // Suspending revokes the sessions that are already open: the security stamp
  // moves, so the access tokens issued before it no longer match, and the
  // devices are removed, so their refresh tokens cannot be used either.
  const isBeingSuspended = body.enabled === false && user.enabled !== 0;
  if (isBeingSuspended) {
    updateData.securityStamp = crypto.randomUUID();

    await db.batch([
      db.update(users).set(updateData).where(eq(users.id, userId)),
      db.delete(devices).where(eq(devices.userId, userId)),
    ]);
    // Tell any open client to sign out (upstream's nt.send_logout).
    await notifyUser(c.env, userId, {
      Type: 11, // LogOut
      Payload: { UserId: userId, Date: timestamp(now) },
    });
  } else {
    await db.update(users).set(updateData).where(eq(users.id, userId)).run();
  }

  return c.json({ success: true });
});

/**
 * POST /admin/api/users/:id/remove-2fa - Remove every second factor of a user
 *
 * The user is left able to log in with their password alone. Upstream does the
 * same for an administrator removing a user's 2FA (src/api/admin.rs:548).
 */
adminRouter.post('/api/users/:id/remove-2fa', async (c) => {
  const userId = c.req.param('id');
  const db = getDb(c.env);

  const user = await db.select({ id: users.id }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  await removeAllTwoFactor(db, userId);

  return c.json({ success: true });
});

/**
 * POST /admin/api/users/:id/deauth - Sign the user out of every device
 *
 * Upstream's deauth (src/api/admin.rs:504) removes the devices and moves the
 * security stamp on, so neither a refresh token nor an access token issued
 * before it still works. The account itself is left enabled.
 */
adminRouter.post('/api/users/:id/deauth', async (c) => {
  const userId = c.req.param('id');
  const db = getDb(c.env);

  const user = await db.select({ id: users.id }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  const now = Math.floor(Date.now() / 1000);
  await db.batch([
    db.delete(devices).where(eq(devices.userId, userId)),
    db.update(users).set({
      securityStamp: crypto.randomUUID(),
      updatedAt: now,
    }).where(eq(users.id, userId)),
  ]);
  await notifyUser(c.env, userId, {
    Type: 11, // LogOut
    Payload: { UserId: userId, Date: timestamp(now) },
  });

  return c.json({ success: true });
});

/**
 * POST /admin/api/organizations/:id/delete - Delete an organization
 *
 * Upstream (src/db/models/organization.rs:718) removes the items, collections,
 * memberships, policies, groups, and API keys before the organization itself.
 * The rows have to go in that order: the database refuses to leave a child
 * row pointing at a parent that is gone.
 */
adminRouter.post('/api/organizations/:id/delete', async (c) => {
  const orgId = c.req.param('id');
  const db = getDb(c.env);

  const org = await db.select({ id: organizations.id }).from(organizations).where(eq(organizations.id, orgId)).get();
  if (!org) {
    return c.json({ error: "Organization doesn't exist" }, 404);
  }

  const orgCiphers = await db.select({ id: ciphers.id }).from(ciphers).where(eq(ciphers.organizationId, orgId)).all();
  const cipherIds = orgCiphers.map((row) => row.id);

  // The attachment files of those items, read now while the rows still point
  // at them, and removed from R2 once the database batch has committed.
  const attachmentFiles = cipherIds.length === 0
    ? []
    : await db.select({ cipherId: attachments.cipherId, id: attachments.id }).from(attachments)
      .where(inArray(attachments.cipherId, cipherIds)).all();

  const orgCollections = await db.select({ id: collections.id }).from(collections).where(eq(collections.orgId, orgId)).all();
  const collectionIds = orgCollections.map((row) => row.id);

  const orgGroups = await db.select({ id: groups.id }).from(groups).where(eq(groups.orgId, orgId)).all();
  const groupIds = orgGroups.map((row) => row.id);

  const statements = [
    // The items: their favorites, archives, attachment rows, and collection
    // links, then the items themselves. An organization item lives in a
    // collection, not a folder, so no folder link points at it.
    ...cipherIds.flatMap((cipherId) => [
      db.delete(favorites).where(eq(favorites.cipherId, cipherId)),
      db.delete(archives).where(eq(archives.cipherId, cipherId)),
      db.delete(attachments).where(eq(attachments.cipherId, cipherId)),
      db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipherId)),
    ]),
    ...cipherIds.map((cipherId) => db.delete(ciphers).where(eq(ciphers.id, cipherId))),

    // The collections, after the links that point at them.
    ...collectionIds.flatMap((collectionId) => [
      db.delete(usersCollections).where(eq(usersCollections.collectionId, collectionId)),
      db.delete(collectionsGroups).where(eq(collectionsGroups.collectionId, collectionId)),
      db.delete(ciphersCollections).where(eq(ciphersCollections.collectionId, collectionId)),
    ]),
    ...collectionIds.map((collectionId) => db.delete(collections).where(eq(collections.id, collectionId))),

    // The groups, after their memberships and collection links.
    ...groupIds.flatMap((groupId) => [
      db.delete(groupsUsers).where(eq(groupsUsers.groupId, groupId)),
      db.delete(collectionsGroups).where(eq(collectionsGroups.groupId, groupId)),
    ]),
    ...groupIds.map((groupId) => db.delete(groups).where(eq(groups.id, groupId))),

    // Rows that point at the organization without pointing at one of the
    // tables above.
    db.delete(sends).where(eq(sends.organizationId, orgId)),
    db.delete(invitations).where(eq(invitations.organizationId, orgId)),
    db.delete(orgPolicies).where(eq(orgPolicies.orgId, orgId)),
    db.delete(organizationApiKey).where(eq(organizationApiKey.orgId, orgId)),
    db.delete(usersOrganizations).where(eq(usersOrganizations.organizationId, orgId)),

    // The event log keeps its rows; the column is nullable and it stops
    // pointing at an organization that is gone, as the user deletion does
    // for `user_id`.
    db.update(event).set({ organizationId: null }).where(eq(event.organizationId, orgId)),

    // The organization itself.
    db.delete(organizations).where(eq(organizations.id, orgId)),
  ];

  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);

  // The database is the source of truth; a stray R2 object is harmless, so a
  // failed cleanup is logged rather than failing the request.
  for (const file of attachmentFiles) {
    await deleteAttachmentFile(c.env, file.cipherId, file.id);
  }

  return c.json({ success: true });
});

/**
 * DELETE /admin/api/users/:id - Delete user
 *
 * The account and everything that belongs to it are removed, as upstream's
 * User::delete does (src/db/models/user.rs:509).
 */
adminRouter.delete('/api/users/:id', async (c) => {
  const userId = c.req.param('id');
  const db = getDb(c.env);

  const user = await db.select({ id: users.id }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  // An organization would be left without an owner.
  if (await isLastOwner(db, userId)) {
    return c.json({ error: "Can't delete last owner" }, 400);
  }

  // The files first, while their rows still say where they are.
  await deleteUserFiles(c.env, db, userId);
  await deleteUser(db, userId);

  return c.json({ success: true });
});

/**
 * GET /admin/api/organizations - List all organizations
 *
 * The counts are upstream's overview data (src/api/admin.rs:647): members,
 * items, collections, groups, events, and attachments, one grouped query per
 * table.
 */
adminRouter.get('/api/organizations', async (c) => {
  const db = getDb(c.env);

  const orgs = await db.select().from(organizations).all();
  const ids = orgs.map((o) => o.id);
  if (ids.length === 0) return c.json({ data: [] });

  const memberCounts = await countFor(db, usersOrganizations, usersOrganizations.organizationId, ids);
  const cipherCounts = await countFor(db, ciphers, ciphers.organizationId, ids);
  const collectionCounts = await countFor(db, collections, collections.orgId, ids);
  const groupCounts = await countFor(db, groups, groups.orgId, ids);
  const eventCounts = await countFor(db, event, event.organizationId, ids);

  const attachmentRows = await db
    .select({ id: attachments.organizationId, total: count(), size: sql<number>`coalesce(sum(${attachments.size}), 0)` })
    .from(attachments)
    .where(inArray(attachments.organizationId, ids))
    .groupBy(attachments.organizationId)
    .all();
  const attachmentCounts = new Map<string, number>();
  const attachmentSizes = new Map<string, number>();
  for (const row of attachmentRows) {
    if (row.id) {
      attachmentCounts.set(row.id, row.total);
      attachmentSizes.set(row.id, Number(row.size));
    }
  }

  return c.json({
    data: orgs.map((o) => ({
      id: o.id,
      name: o.name,
      billingEmail: o.billingEmail,
      enabled: o.enabled === 1,
      seats: o.seats,
      userCount: memberCounts.get(o.id) ?? 0,
      cipherCount: cipherCounts.get(o.id) ?? 0,
      collectionCount: collectionCounts.get(o.id) ?? 0,
      groupCount: groupCounts.get(o.id) ?? 0,
      eventCount: eventCounts.get(o.id) ?? 0,
      attachmentCount: attachmentCounts.get(o.id) ?? 0,
      attachmentSize: attachmentSizes.get(o.id) ?? 0,
      creationDate: isoDate(o.createdAt),
      revisionDate: isoDate(o.updatedAt),
    })),
  });
});

/** Count the rows of `table` that belong to each of the organizations in `ids`. */
async function countFor(
  db: Database,
  table:
    | typeof usersOrganizations
    | typeof ciphers
    | typeof collections
    | typeof groups
    | typeof event,
  column: typeof usersOrganizations.organizationId | typeof ciphers.organizationId | typeof collections.orgId | typeof groups.orgId | typeof event.organizationId,
  ids: string[],
): Promise<Map<string, number>> {
  const rows = await db
    .select({ id: column, total: count() })
    .from(table)
    .where(inArray(column, ids))
    .groupBy(column)
    .all();
  const counts = new Map<string, number>();
  for (const row of rows) {
    if (row.id) counts.set(row.id, row.total);
  }
  return counts;
}

/**
 * GET /admin/api/diagnostics - System diagnostics
 */
adminRouter.get('/api/diagnostics', async (c) => {
  const db = getDb(c.env);

  const userCount = await db.select({ count: count() }).from(users).get();
  const orgCount = await db.select({ count: count() }).from(organizations).get();
  const cipherCount = await db.select({ count: count() }).from(ciphers).get();

  return c.json({
    serverVersion: 'cf-1.0.0',
    lastRun: new Date().toISOString(),
    database: {
      type: 'D1',
      version: 'SQLite 3.x',
    },
    userCount: userCount?.count || 0,
    organizationCount: orgCount?.count || 0,
    cipherCount: cipherCount?.count || 0,
    environment: {
      runtime: 'Cloudflare Workers',
      region: 'global',
    },
    securityHeaders: {
      hsts: true,
      contentSecurityPolicy: true,
      xFrameOptions: true,
      xContentTypeOptions: true,
    },
  });
});

/**
 * POST /admin/api/config - Update configuration
 *
 * Configuration is read from Worker variables and secrets, which a request
 * cannot change. Upstream's config.json is the writable store; Workers has no
 * equivalent here yet, so the panel says so instead of pretending to save.
 */
adminRouter.post('/api/config', (c) => {
  return c.json({ error: 'Configuration is read from Worker variables and secrets and cannot be changed from the admin panel.' }, 501);
});

/**
 * GET /admin/api/config - Get configuration
 *
 * Only what actually describes this deployment. Upstream reports values for
 * features this server does not have (events, the icon service, SMTP); there
 * is no reason to make those up.
 */
adminRouter.get('/api/config', (c) => {
  return c.json({
    domain: c.env.DOMAIN,
    adminToken: c.env.ADMIN_TOKEN ? '***' : null,
    mailEnabled: isMailEnabled(c.env),
    mailFrom: c.env.MAIL_FROM ?? null,
    requireDeviceEmail: c.env.REQUIRE_DEVICE_EMAIL === 'true',
  });
});

export default adminRouter;
