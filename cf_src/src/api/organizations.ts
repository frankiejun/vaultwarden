import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, orgMemberMiddleware, ownerMiddleware, adminOrgMiddleware, managerMiddleware, collectionManagerMiddleware, orgCollectionMiddleware } from '../auth/guards';
import { getDb } from '../db';
import {
  ciphersCollections,
  collections,
  collectionsGroups,
  groups,
  groupsUsers,
  organizations,
  users,
  usersCollections,
  usersOrganizations,
} from '../db/schema';
import { eq, and, inArray } from 'drizzle-orm';
import type { BatchItem } from 'drizzle-orm/batch';
import { isMailEnabled } from '../mail';
import { MEMBERSHIP_STATUS_ACCEPTED, MEMBERSHIP_STATUS_CONFIRMED, MEMBERSHIP_TYPE_OWNER } from '../db/membership';
import { findVisibleCollections, loadUserAccess } from './cipher-access';
import { loadProfileOrganizations, serializeProfileOrganization } from './profile-serialize';
import { clientStatus, clientType, serializeCollection, serializeOrganization } from './org-admin';
import { checkValidPassword } from '../auth/user-password';

/**
 * The organization routes that predate `src/api/org-admin.ts`: the user's
 * organization list, the vault-level reads, creation and the collection CRUD.
 *
 * The Admin Console routes (members, policies, groups, keys, API key) live in
 * `org-admin.ts`. Both routers are mounted at `/api/organizations`; Hono tries
 * this one first, but it has no handler for `users`/`policies`/`groups`, so a
 * request for those falls through to the other router. The serializers are
 * shared so the shapes stay identical.
 */
const orgsRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

orgsRouter.use('*', authMiddleware());

/** One grant the clients send with a collection or group. */
interface AccessGrant {
  id: string;
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

/**
 * `/api/collections` — the collections the user can see (upstream's
 * `get_user_collections`, organizations.rs:349).
 *
 * The Web Vault's main view calls this alongside sync. It is the user's
 * visible collections, not the organization admin list.
 */
const collectionsRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

collectionsRouter.use('*', authMiddleware());

collectionsRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const visible = await findVisibleCollections(db, userId);
  return c.json({
    data: visible.map(serializeCollection),
    object: 'list',
    continuationToken: null,
  });
});

export { collectionsRouter };

/**
 * GET /api/organizations - List all organizations the user belongs to
 *
 * Each entry is a profileOrganization, the shape the clients expect
 * (src/db/models/organization.rs:782), the same one sync returns.
 */
orgsRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const access = await loadUserAccess(db, userId);
  const entries = await loadProfileOrganizations(db, access, [MEMBERSHIP_STATUS_CONFIRMED]);
  const mailEnabled = isMailEnabled(c.env);

  return c.json({
    Data: entries.map((entry) => serializeProfileOrganization(entry.org, entry.membership, userId, mailEnabled)),
    Object: 'list',
  });
});

/**
 * GET /api/organizations/:id - one organization (upstream `get_organization`).
 *
 * The shape is `Organization::to_json`, shared with create and update; the
 * Admin Console reads it when it opens an organization.
 */
orgsRouter.get('/:id', orgMemberMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);

  const org = await db.select().from(organizations)
    .where(eq(organizations.id, orgId))
    .get();

  if (!org) {
    return c.json({ error: 'Organization not found' }, 404);
  }

  // The clients read lower camel case; the older tests and a few older
  // clients also read the PascalCase fields, so both are present.
  return c.json({
    ...serializeOrganization(org, isMailEnabled(c.env)),
    Id: org.id,
    Name: org.name,
    BillingEmail: org.billingEmail,
    BusinessName: org.businessName,
    Identifier: org.identifier,
    Enabled: org.enabled === 1,
    UseGroups: org.useGroups === 1,
    UseDirectory: org.useDirectory === 1,
    UseEvents: org.useEvents === 1,
    UseTotp: org.useTotp === 1,
    UsePolicies: org.usePolicies === 1,
    UseSecretsManager: org.useSecretsManager === 1,
    MaxCollections: org.maxCollections,
    MaxStorage: org.maxStorage,
    Seats: org.seats,
    Plan: org.plan,
    Key: org.key,
    CreationDate: org.createdAt ? new Date(org.createdAt * 1000).toISOString() : null,
    RevisionDate: org.updatedAt ? new Date(org.updatedAt * 1000).toISOString() : null,
  });
});

/**
 * GET /api/organizations/:id/private-key - Organization private key (Manage users required)
 *
 * Upstream vaultwarden never returns the organization private key from the list or
 * detail routes; it is only served from a dedicated endpoint guarded by Manage users:
 * `GET /organizations/<org_id>/private-key`, behind
 * `permission_headers!(ManageUsersHeaders, CustomPermission::ManageUsers)`.
 *
 * The existing guard closest to that permission is `adminOrgMiddleware()` (type 0 or 1),
 * which is upstream's `is_confirmed_and_admin()`. Upstream also lets a Custom member
 * (type 4) holding `CustomPermission::ManageUsers` through; this port has neither the
 * custom-permissions table nor a `manage_users` column, so that path is not expressible
 * here and the endpoint stays at the stricter Owner/Admin check.
 */
orgsRouter.get('/:id/private-key', adminOrgMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);

  const org = await db.select({
    privateKey: organizations.privateKey,
  }).from(organizations)
    .where(eq(organizations.id, orgId))
    .get();

  if (!org) {
    return c.json({ error: 'Organization not found' }, 404);
  }

  return c.json({
    Object: 'organizationPrivateKey',
    PrivateKey: org.privateKey,
  });
});

/**
 * POST /api/organizations - create an organization (upstream `create_organization`).
 *
 * The creator becomes its confirmed owner with access to every collection,
 * and the initial collection is created alongside it.
 */
orgsRouter.post('/', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    name?: string;
    billingEmail?: string;
    collectionName?: string;
    key?: string;
    keys?: { encryptedPrivateKey?: string; publicKey?: string };
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const orgId = crypto.randomUUID();
  const publicKey = body.keys?.publicKey ?? null;
  const privateKey = body.keys?.encryptedPrivateKey ?? null;

  // The organization, its first owner and its first collection arrive
  // together, so a failure leaves no organization without an owner.
  await db.batch([
    db.insert(organizations).values({
      id: orgId,
      name: body.name || 'New Organization',
      billingEmail: body.billingEmail || '',
      businessName: null,
      enabled: 1,
      createdAt: now,
      updatedAt: now,
      useGroups: 0,
      useDirectory: 0,
      useEvents: 0,
      useTotp: 1,
      usePolicies: 0,
      useSecretsManager: 0,
      maxCollections: 0,
      maxStorage: 0,
      seats: 0,
      plan: null,
      key: body.key || null,
      privateKey,
      publicKey,
    }),
    db.insert(usersOrganizations).values({
      id: crypto.randomUUID(),
      userId,
      organizationId: orgId,
      type: MEMBERSHIP_TYPE_OWNER,
      status: MEMBERSHIP_STATUS_CONFIRMED,
      enabled: 1,
      confirmed: 1,
      accessAll: 1,
      key: body.key || null,
      hasPassword: 1,
      createdAt: now,
      updatedAt: now,
    }),
    db.insert(collections).values({
      id: crypto.randomUUID(),
      orgId,
      name: body.collectionName || body.name || '',
      externalId: null,
      createdAt: now,
      updatedAt: now,
    }),
  ]);

  const created = await db.select().from(organizations).where(eq(organizations.id, orgId)).get();
  return c.json({
    ...serializeOrganization(created!, isMailEnabled(c.env)),
    Id: orgId,
    Name: created?.name,
    BillingEmail: created?.billingEmail,
    CreationDate: new Date(now * 1000).toISOString(),
    RevisionDate: new Date(now * 1000).toISOString(),
  });
});

/**
 * PUT /api/organizations/:id - update an organization (upstream `put_organization`).
 *
 * Only an owner may do this. The keys are stored once, when the organization
 * has none yet, and an incomplete pair is ignored.
 */
orgsRouter.put('/:id', ownerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = await c.req.json<{
    name?: string;
    billingEmail?: string;
    keys?: { encryptedPrivateKey?: string; publicKey?: string };
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const org = await db.select().from(organizations).where(eq(organizations.id, orgId)).get();
  if (!org) return c.json({ error: 'Organization not found' }, 404);

  const update: Partial<typeof organizations.$inferInsert> = { updatedAt: now };
  if (body.name !== undefined) update.name = body.name;
  if (body.billingEmail !== undefined) update.billingEmail = body.billingEmail.toLowerCase();

  const publicKey = body.keys?.publicKey?.trim();
  const privateKey = body.keys?.encryptedPrivateKey?.trim();
  if (publicKey && privateKey && !org.publicKey?.trim() && !org.privateKey?.trim()) {
    update.publicKey = publicKey;
    update.privateKey = privateKey;
  }

  await db.update(organizations).set(update).where(eq(organizations.id, orgId)).run();
  const saved = await db.select().from(organizations).where(eq(organizations.id, orgId)).get();
  return c.json(serializeOrganization(saved!, isMailEnabled(c.env)));
});

/**
 * DELETE /api/organizations/:id - delete an organization (upstream `delete_organization`).
 *
 * The owner proves their identity with the master password. Upstream also
 * accepts a one-time password here; this port has no protected-action OTP, so
 * only the password is accepted and an OTP is refused explicitly.
 */
orgsRouter.delete('/:id', ownerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const userId = c.get('userId');
  const db = getDb(c.env);

  const body: { masterPasswordHash?: string; otp?: string } = await c.req.json().catch(() => ({}));
  if (!body.masterPasswordHash) {
    return c.json({ error: body.otp ? 'One-time password is not supported' : 'Invalid password' }, 400);
  }
  const user = await db.select({ passwordHash: users.passwordHash }).from(users).where(eq(users.id, userId)).get();
  if (!(await checkValidPassword(user, body.masterPasswordHash))) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  // Delete all related data, children before parents.
  await db.delete(collectionsGroups).where(eq(collectionsGroups.collectionId, orgId)).run();
  await db.delete(groupsUsers).where(eq(groupsUsers.groupId, orgId)).run();
  await db.delete(groups).where(eq(groups.orgId, orgId)).run();
  await db.delete(collections).where(eq(collections.orgId, orgId)).run();
  await db.delete(usersOrganizations).where(eq(usersOrganizations.organizationId, orgId)).run();
  await db.delete(organizations).where(eq(organizations.id, orgId)).run();

  return c.text('');
});

/**
 * GET /api/organizations/:id/members - the member list.
 *
 * An older spelling of `/users`; the existing tests use it. The detailed list
 * (with `/users`) returns the same members in the shape the Admin Console
 * reads.
 */
orgsRouter.get('/:id/members', managerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);

  const members = await db.select({
    id: usersOrganizations.id,
    userId: usersOrganizations.userId,
    type: usersOrganizations.type,
    status: usersOrganizations.status,
    enabled: usersOrganizations.enabled,
    accessAll: usersOrganizations.accessAll,
    externalId: usersOrganizations.externalId,
    hasPassword: usersOrganizations.hasPassword,
    createdAt: usersOrganizations.createdAt,
  }).from(usersOrganizations)
    .where(eq(usersOrganizations.organizationId, orgId))
    .all();

  const memberDetails = [];
  for (const member of members) {
    const user = await db.select({ email: users.email, name: users.name })
      .from(users).where(eq(users.id, member.userId)).get();
    memberDetails.push({
      id: member.id,
      userId: member.userId,
      email: user?.email ?? '',
      name: clientStatus(member.status) >= MEMBERSHIP_STATUS_ACCEPTED ? user?.name ?? '' : null,
      externalId: member.externalId,
      type: clientType(member.type),
      status: clientStatus(member.status),
      enabled: member.enabled === 1,
      accessAll: member.accessAll === 1,
      hasPassword: member.hasPassword === 1,
      creationDate: member.createdAt ? new Date(member.createdAt * 1000).toISOString() : null,
      object: 'organizationMember',
    });
  }

  // Both casings, as on the organization detail route.
  return c.json({
    data: memberDetails,
    object: 'list',
    continuationToken: null,
    Data: memberDetails.map((member) => ({
      Id: member.id,
      UserId: member.userId,
      Email: member.email,
      Name: member.name,
      Type: member.type,
      Status: member.status,
      Enabled: member.enabled,
      AccessAll: member.accessAll,
      HasPassword: member.hasPassword,
      CreationDate: member.creationDate,
      Object: 'organizationMember',
    })),
    Object: 'list',
  });
});

/**
 * The collections of the organization (upstream `get_org_collections`), as the
 * Admin Console and the vault's collection picker read them.
 */
orgsRouter.get('/:id/collections', managerMiddleware(), collectionManagerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);

  const orgCollections = await db.select().from(collections)
    .where(eq(collections.orgId, orgId))
    .all();

  return c.json({
    data: orgCollections.map(serializeCollection),
    object: 'list',
    continuationToken: null,
  });
});

/**
 * The body of a collection create or update (upstream `FullCollectionData`).
 *
 * `users` name members by membership id, the id the clients call
 * organizationUserId; it is resolved to the user id the grants table stores.
 */
interface CollectionBody {
  name: string | null;
  externalId: string | null;
  users: AccessGrant[];
  groups: AccessGrant[];
}

function collectionBody(raw: Record<string, unknown>): CollectionBody {
  const grants = (value: unknown): AccessGrant[] => {
    if (!Array.isArray(value)) return [];
    return value.flatMap((entry): AccessGrant[] => {
      if (typeof entry !== 'object' || entry === null) return [];
      const row = entry as Record<string, unknown>;
      if (typeof row.id !== 'string') return [];
      return [{
        id: row.id,
        readOnly: row.readOnly === true,
        hidePasswords: row.hidePasswords === true,
        manage: row.manage === true,
      }];
    });
  };
  return {
    name: typeof raw.name === 'string' ? raw.name : null,
    externalId: typeof raw.externalId === 'string' ? raw.externalId : null,
    users: grants(raw.users),
    groups: grants(raw.groups),
  };
}

/**
 * Replace a collection's access lists. A grant for a member with
 * organization-wide access is skipped, as upstream does.
 */
async function saveCollectionAccess(
  db: ReturnType<typeof getDb>,
  orgId: string,
  collectionId: string,
  body: CollectionBody,
): Promise<{ error: string } | null> {
  if (body.groups.length > 0) {
    const known = await db.select({ id: groups.id }).from(groups).where(eq(groups.orgId, orgId)).all();
    const knownIds = new Set(known.map((row) => row.id));
    const unknown = body.groups.find((grant) => !knownIds.has(grant.id));
    if (unknown) return { error: `Group ${unknown.id} does not belong to organization ${orgId}!` };
  }

  const memberIds = [...new Set(body.users.map((grant) => grant.id))];
  const members = memberIds.length === 0
    ? []
    : await db.select({ id: usersOrganizations.id, userId: usersOrganizations.userId, accessAll: usersOrganizations.accessAll })
      .from(usersOrganizations)
      .where(and(eq(usersOrganizations.organizationId, orgId), inArray(usersOrganizations.id, memberIds)))
      .all();
  if (members.length !== memberIds.length) return { error: 'User is not part of organization' };
  const memberByMemberId = new Map(members.map((member) => [member.id, member]));

  const statements: BatchItem<'sqlite'>[] = [
    db.delete(collectionsGroups).where(eq(collectionsGroups.collectionId, collectionId)),
    db.delete(usersCollections).where(eq(usersCollections.collectionId, collectionId)),
  ];
  for (const grant of body.groups) {
    statements.push(db.insert(collectionsGroups).values({
      collectionId,
      groupId: grant.id,
      readOnly: grant.readOnly ? 1 : 0,
      hidePasswords: grant.hidePasswords ? 1 : 0,
      manage: grant.manage ? 1 : 0,
    }));
  }
  for (const grant of body.users) {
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
  const [first, ...rest] = statements;
  if (first) await db.batch([first, ...rest]);
  return null;
}

/**
 * POST /api/organizations/:id/collections - create a collection
 * (upstream `post_organization_collections`).
 *
 * Without access lists the collection is created empty; older clients send a
 * simple `{ name, externalId }` body, which still works.
 */
orgsRouter.post('/:id/collections', managerMiddleware(), collectionManagerMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const body = collectionBody(await c.req.json<Record<string, unknown>>());
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  if (!body.name) return c.json({ error: 'The Name field is required.' }, 400);

  const collectionId = crypto.randomUUID();
  await db.insert(collections).values({
    id: collectionId,
    orgId,
    name: body.name,
    externalId: body.externalId,
    createdAt: now,
    updatedAt: now,
  }).run();

  const accessError = await saveCollectionAccess(db, orgId, collectionId, body);
  if (accessError) {
    // The collection itself stays, as upstream leaves it behind when a grant
    // is rejected; the error tells the caller what to fix.
    return c.json({ error: accessError.error }, 400);
  }

  const created = await db.select().from(collections).where(eq(collections.id, collectionId)).get();
  return c.json(serializeCollection(created!));
});

/**
 * PUT /api/organizations/:id/collections/:collId - update a collection
 * (upstream `put_organization_collection_update`).
 */
orgsRouter.put('/:id/collections/:collId', managerMiddleware(), collectionManagerMiddleware(), orgCollectionMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const collId = c.req.param('collId');
  const body = collectionBody(await c.req.json<Record<string, unknown>>());
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const update: Partial<typeof collections.$inferInsert> = { updatedAt: now };
  if (body.name !== null && body.name.trim() !== '') update.name = body.name;
  if (body.externalId !== null && body.externalId.trim() !== '') update.externalId = body.externalId;

  await db.update(collections)
    .set(update)
    .where(and(eq(collections.id, collId), eq(collections.orgId, orgId)))
    .run();

  const accessError = await saveCollectionAccess(db, orgId, collId, body);
  if (accessError) return c.json({ error: accessError.error }, 400);

  const saved = await db.select().from(collections).where(eq(collections.id, collId)).get();
  return c.json(saved ? serializeCollection(saved) : {});
});

/**
 * DELETE /api/organizations/:id/collections/:collId - delete a collection
 * (upstream `delete_organization_collection`).
 */
orgsRouter.delete('/:id/collections/:collId', managerMiddleware(), collectionManagerMiddleware(), orgCollectionMiddleware(), async (c) => {
  const orgId = c.get('orgId')!;
  const collId = c.req.param('collId');
  const db = getDb(c.env);

  // The rows that point at the collection go first: the database refuses to
  // leave them pointing at a collection that is gone.
  await db.batch([
    db.delete(usersCollections).where(eq(usersCollections.collectionId, collId)),
    db.delete(collectionsGroups).where(eq(collectionsGroups.collectionId, collId)),
    db.delete(ciphersCollections).where(eq(ciphersCollections.collectionId, collId)),
    db.delete(collections).where(and(eq(collections.id, collId), eq(collections.orgId, orgId))),
  ]);

  return c.text('');
});

export default orgsRouter;
