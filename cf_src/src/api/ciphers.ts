import { Hono } from 'hono';
import type { Context } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, cipherAccessMiddleware, cipherCollectionIds, getConfirmedMembership, orgBodyMiddleware, canAccessCollections, canEditAnyCollection, parseCollectionIds } from '../auth/guards';
import { getDb } from '../db';
import { archives, attachments, ciphers, collections, favorites, folders, foldersCiphers, ciphersCollections, usersOrganizations } from '../db/schema';
import { and, eq, inArray, isNull, sql } from 'drizzle-orm';
import { buildCipherContext, cipherTypeData, serializeCipher } from './cipher-serialize';
import {
  attachmentDownloadUrl,
  createAttachmentLegacy,
  createAttachmentV2,
  deleteAttachment,
  deleteAttachmentFile,
  uploadAttachmentV2,
} from './attachments';
import {
  MEMBERSHIP_STATUS_CONFIRMED,
  MEMBERSHIP_TYPE_ADMIN,
  MEMBERSHIP_TYPE_OWNER,
} from '../db/membership';
import { canReachCipherWithAccess, cipherPermissions, findVisibleCiphers, loadUserAccess } from './cipher-access';
import { notifyUser, timestamp } from './notifications';

const ciphersRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

// All cipher routes require authentication
ciphersRouter.use('*', authMiddleware());

/** The body a client sends when it creates or changes an item. */
interface CipherBody {
  id?: string;
  type?: number;
  name?: string;
  notes?: string;
  fields?: unknown;
  passwordHistory?: unknown;
  key?: string | null;
  folderId?: string | null;
  favorite?: boolean;
  reprompt?: number;
  organizationId?: string | null;
  collectionIds?: string[] | string;
  encryptedFor?: string;
  lastKnownRevisionDate?: string;
  archivedDate?: string;
  creationDate?: string;
  data?: string;
  login?: unknown;
  secureNote?: unknown;
  card?: unknown;
  identity?: unknown;
  sshKey?: unknown;
  bankAccount?: unknown;
  driversLicense?: unknown;
  passport?: unknown;
}

/**
 * GET /api/ciphers - List all personal ciphers
 *
 * Upstream answers with `{ data, object: "list", continuationToken: null }`
 * (src/api/core/ciphers.rs:228).
 */
ciphersRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const userCiphers = await db.select().from(ciphers)
    .where(and(eq(ciphers.userId, userId), isNull(ciphers.organizationId)))
    .all();

  // Deleted items are not part of the list.
  const activeCiphers = userCiphers.filter((cipher) => !cipher.deletedDate || cipher.deletedDate === 0);

  const context = await buildCipherContext(db, userId, activeCiphers);

  return c.json({
    data: activeCiphers.map((cipher) => serializeCipher(cipher, context)),
    object: 'list',
    continuationToken: null,
  });
});

/**
 * POST /api/ciphers - Create a new cipher
 */
ciphersRouter.post('/', orgBodyMiddleware(), async (c) => {
  const body = c.get('requestBody') as CipherBody;
  return createCipherFromBody(c, body);
});

/**
 * Create an item, from a body the caller has already validated the membership
 * of. Shared with `/ciphers/create` and `/ciphers/admin`, whose body wraps the
 * item and its collections.
 */
async function createCipherFromBody(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  body: CipherBody,
) {
  const userId = c.get('userId');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const cipherId = body.id || crypto.randomUUID();

  if (typeof body.type !== 'number') {
    return c.json({ error: 'Invalid type' }, 400);
  }

  const content = cipherTypeData(body.type, body as unknown as Record<string, unknown>);
  if (!content) {
    return c.json({ error: 'Invalid type' }, 400);
  }

  const organizationId = body.organizationId ?? null;
  const collectionIds = organizationId ? parseCollectionIds(body.collectionIds) : [];

  if (organizationId) {
    const membership = await db.select({ type: usersOrganizations.type })
      .from(usersOrganizations)
      .where(and(
        eq(usersOrganizations.userId, userId),
        eq(usersOrganizations.organizationId, organizationId),
        eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
      ))
      .get();
    if (!membership) {
      return c.json({ error: "You don't have permission to add item to organization" }, 400);
    }

    if (!await canAccessCollections(c.env, userId, organizationId, collectionIds, true)) {
      return c.json({ error: 'Insufficient collection permissions' }, 403);
    }
  }

  // The folder has to belong to the user.
  if (body.folderId) {
    const folder = await db.select({ id: folders.id })
      .from(folders)
      .where(and(eq(folders.id, body.folderId), eq(folders.userId, userId)))
      .get();
    if (!folder) {
      return c.json({ error: 'Invalid folder' }, 400);
    }
  }

  const newCipher = {
    id: cipherId,
    userId: organizationId ? null : userId,
    organizationId,
    type: body.type,
    name: content.name,
    notes: content.notes,
    fields: content.fields,
    data: content.data,
    passwordHistory: content.passwordHistory,
    revisionDate: now,
    creationDate: now,
    deletedDate: null,
    reprompt: body.reprompt === 1 ? 1 : 0,
    key: body.key ?? null,
  };

  await db.insert(ciphers).values(newCipher).run();

  for (const collectionId of collectionIds) {
    await db.insert(ciphersCollections).values({ cipherId, collectionId }).run();
  }

  if (body.folderId && !organizationId) {
    await db.insert(foldersCiphers).values({
      folderId: body.folderId,
      cipherId: cipherId,
    }).run();
  }

  if (body.favorite) {
    await db.insert(favorites).values({ userId, cipherId }).run();
  }

  const stored = await db.select().from(ciphers).where(eq(ciphers.id, cipherId)).get();
  const context = await buildCipherContext(db, userId, [stored!]);
  // Tell this user's other devices there is a new item (upstream's
  // nt.send_cipher_update with SyncCipherCreate).
  await notifyUser(c.env, userId, {
    Type: 1,
    Payload: { Id: cipherId, UserId: organizationId ? null : userId, OrganizationId: organizationId, RevisionDate: timestamp(now) },
    ContextId: c.get('deviceId') ?? null,
  });
  return c.json(serializeCipher(stored!, context));
}

/** The body of `/ciphers/create` and `/ciphers/admin`: the item inside `cipher`. */
async function cipherCreateBody(c: Context<{ Bindings: Env; Variables: Variables }>, next: () => Promise<void>) {
  const raw = await c.req.json<Record<string, unknown>>().catch((): Record<string, unknown> => ({}));
  const item = unwrapShareBody(raw);
  // A body with no `cipher` wrapper is a flat item (the older clients).
  c.set('requestBody', {
    ...raw,
    ...item,
    collectionIds: parseCollectionIds(raw['collectionIds'] ?? raw['CollectionIds'] ?? item.collectionIds),
  });
  await next();
}

/** POST /ciphers/create and /ciphers/admin — create or clone an item (ciphers.rs:503). */
async function createSharedCipher(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  admin: boolean,
) {
  const body = c.get('requestBody') as CipherBody;
  // The body's organization membership and collection rights are checked by
  // createCipherFromBody; only the administrative scope adds a check here.
  if (admin && !body.organizationId) {
    return c.json({ error: 'Cipher is not owned by an organization' }, 404);
  }
  if (admin && body.organizationId) {
    const membership = await getConfirmedMembership(c.env, c.get('userId'), body.organizationId);
    if (!membership || !isOrgAdmin(membership)) {
      return c.json({ error: 'Cipher is not write accessible' }, 400);
    }
  }
  return createCipherFromBody(c, body);
}

/**
 * POST /api/ciphers/import - Import personal ciphers
 *
 * Upstream's request body has the ciphers, the folders, and the pairs of
 * (cipher index, folder index) that say which cipher goes in which folder
 * (src/api/core/ciphers.rs:932).
 */
ciphersRouter.post('/import', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    ciphers?: CipherBody[];
    folders?: Array<{ id?: string; name?: string }>;
    folderRelationships?: Array<{ key: number; value: number }>;
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  // The folders the user already has are reused, the others are created.
  const existingFolders = await db.select({ id: folders.id })
    .from(folders).where(eq(folders.userId, userId)).all();
  const existingIds = new Set(existingFolders.map((folder) => folder.id));

  const folderIds: string[] = [];
  for (const folder of body.folders ?? []) {
    if (folder.id && existingIds.has(folder.id)) {
      folderIds.push(folder.id);
      continue;
    }

    const folderId = crypto.randomUUID();
    await db.insert(folders).values({
      id: folderId,
      userId,
      name: folder.name ?? '',
      createdAt: now,
      updatedAt: now,
    }).run();
    folderIds.push(folderId);
  }

  // Which folder each imported item goes in, by its position in the list.
  const folderOfCipher = new Map<number, string>();
  for (const relation of body.folderRelationships ?? []) {
    const folderId = folderIds[relation.value];
    if (folderId) folderOfCipher.set(relation.key, folderId);
  }

  for (const [index, cipher] of (body.ciphers ?? []).entries()) {
    if (typeof cipher.type !== 'number') continue;

    const content = cipherTypeData(cipher.type, cipher as unknown as Record<string, unknown>);
    if (!content) continue;

    const cipherId = cipher.id || crypto.randomUUID();

    await db.insert(ciphers).values({
      id: cipherId,
      userId,
      organizationId: null,
      type: cipher.type,
      name: content.name,
      notes: content.notes,
      fields: content.fields,
      data: content.data,
      passwordHistory: content.passwordHistory,
      revisionDate: now,
      creationDate: typeof cipher.creationDate === 'string'
        ? Math.floor(Date.parse(cipher.creationDate) / 1000) || now
        : now,
      deletedDate: null,
      reprompt: cipher.reprompt === 1 ? 1 : 0,
      key: cipher.key ?? null,
    }).run();

    const folderId = folderOfCipher.get(index);
    if (folderId) {
      await db.insert(foldersCiphers).values({ folderId, cipherId }).run();
    }

    if (cipher.favorite) {
      await db.insert(favorites).values({ userId, cipherId }).run();
    }
  }

  return c.json({});
});

/**
 * POST /api/ciphers/purge - Purge all deleted personal ciphers
 */
ciphersRouter.post('/purge', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const deleted = await db.select({ id: ciphers.id })
    .from(ciphers)
    .where(and(
      eq(ciphers.userId, userId),
      isNull(ciphers.organizationId),
      sql`${ciphers.deletedDate} IS NOT NULL AND ${ciphers.deletedDate} > 0`,
    ))
    .all();

  for (const cipher of deleted) {
    await deleteCipherFiles(c.env, cipher.id);
    await deleteCipherRows(db, cipher.id);
  }

  return c.text('');
});

// The routes with a path after the id come first: Hono matches in the order
// the routes were registered, so /:id would otherwise swallow them.

// Bulk operations (upstream's `/ciphers/move`, `/ciphers/delete`,
// `/ciphers/restore`, `/ciphers/archive` and `/ciphers/unarchive`,
// src/api/core/ciphers.rs:2222-2530). They are static paths, so they have to
// come before `/:id`. The DELETE on `/` and the POST `/purge` above are the
// personal variants; these act per item and answer with the changed items.
ciphersRouter.put('/move', moveCiphers);
ciphersRouter.post('/move', moveCiphers);
ciphersRouter.put('/delete', (c) => bulkDelete(c, false));
ciphersRouter.post('/delete', (c) => bulkDelete(c, true));
ciphersRouter.put('/restore', (c) => bulkRestore(c, false));
ciphersRouter.put('/restore-admin', (c) => bulkRestore(c, true));
ciphersRouter.put('/archive', (c) => bulkArchive(c, 'archive'));
ciphersRouter.put('/unarchive', (c) => bulkArchive(c, 'unarchive'));
ciphersRouter.delete('/admin', (c) => bulkAdminDelete(c, true));
ciphersRouter.post('/delete-admin', (c) => bulkAdminDelete(c, true));
ciphersRouter.put('/delete-admin', (c) => bulkAdminDelete(c, false));
// The shared-folder names of the bulk share and delete routes; only the
// collection IDs move (src/api/core/organizations.rs:2531).
ciphersRouter.post('/bulk-shared-folders', bulkShare);
ciphersRouter.post('/bulk-collections', bulkShare);

// The Admin Console's item list, and the variant for a member who may not
// edit every collection (src/api/core/organizations.rs:975-1067).
ciphersRouter.get('/organization-details', orgAdminListMiddleware(), organizationDetails);
ciphersRouter.get('/organization-details/assigned', async (c) => {
  const userId = c.get('userId');
  const orgId = c.req.query('organizationId');
  if (!orgId) return c.json({ error: 'Organization ID required' }, 400);
  const membership = await getConfirmedMembership(c.env, userId, orgId);
  if (!membership) return c.json({ error: 'User is not a confirmed member of the organization' }, 404);
  return assignedOrganizationDetails(c, orgId);
});

// Creating a new item or cloning one (src/api/core/ciphers.rs:503-556). The
// body wraps the item in `cipher` and names the collections it starts in; the
// administrative variant requires organization-wide cipher authority.
ciphersRouter.post('/create', cipherCreateBody, (c) => createSharedCipher(c, false));
ciphersRouter.post('/admin', cipherCreateBody, (c) => createSharedCipher(c, true));

ciphersRouter.put('/:id/share', cipherAccessMiddleware(), orgBodyMiddleware(), shareCipher);
ciphersRouter.post('/:id/share', cipherAccessMiddleware(), orgBodyMiddleware(), shareCipher);

ciphersRouter.post('/:id/collections', cipherAccessMiddleware(), orgBodyMiddleware(), updateCipherCollections);
ciphersRouter.put('/:id/collections', cipherAccessMiddleware(), orgBodyMiddleware(), updateCipherCollections);

// Bitwarden renamed collections to shared folders; the SDK calls both
// (src/api/core/ciphers.rs:1167-1276). `collections_v2` wraps the cipher in an
// `optionalCipherDetails`, `shared-folders` additionally mirrors
// `collectionIds` as `sharedFolderIds`.
ciphersRouter.put('/:id/collections_v2', cipherAccessMiddleware(), orgBodyMiddleware(), updateCipherCollectionsV2);
ciphersRouter.post('/:id/collections_v2', cipherAccessMiddleware(), orgBodyMiddleware(), updateCipherCollectionsV2);
ciphersRouter.put('/:id/shared-folders', cipherAccessMiddleware(), orgBodyMiddleware(), updateSharedFolders);
ciphersRouter.put('/:id/shared-folders_v2', cipherAccessMiddleware(), orgBodyMiddleware(), updateSharedFoldersV2);

// The administrative item routes, behind the member's organization-wide cipher
// authority (upstream's `CipherAccessScope::OrganizationAdmin`).
ciphersRouter.get('/:id/admin', orgAdminCipherMiddleware(), adminCipherView);
ciphersRouter.get('/:id/details', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const context = await buildCipherContext(db, c.get('userId'), [cipher]);
  return c.json(serializeCipher(cipher, context));
});
ciphersRouter.put('/:id/admin', orgAdminCipherMiddleware(), updateCipherAdmin);
ciphersRouter.post('/:id/admin', orgAdminCipherMiddleware(), updateCipherAdmin);
ciphersRouter.put('/:id/delete-admin', orgAdminCipherMiddleware(), (c) => orgAdminSingleDelete(c, false));
ciphersRouter.post('/:id/delete-admin', orgAdminCipherMiddleware(), (c) => orgAdminSingleDelete(c, true));
ciphersRouter.delete('/:id/admin', orgAdminCipherMiddleware(), (c) => orgAdminSingleDelete(c, true));
ciphersRouter.put('/:id/restore-admin', orgAdminCipherMiddleware(), adminRestoreCipher);

// A partial change only moves an item into a folder or marks it a favorite,
// which a member may do even when the item itself is read-only
// (src/api/core/ciphers.rs:1094).
ciphersRouter.put('/:id/partial', cipherAccessMiddleware(), partialCipher);
ciphersRouter.post('/:id/partial', cipherAccessMiddleware(), partialCipher);

// Attachments (upstream src/api/core/ciphers.rs:1709-2158). The v2 route
// comes first so `/attachment/v2` is not read as an attachment id.
ciphersRouter.post('/:id/attachment/v2', createAttachmentV2);
ciphersRouter.post('/:id/attachment', createAttachmentLegacy);
ciphersRouter.post('/:id/attachment/:attachmentId', uploadAttachmentV2);
ciphersRouter.get('/:id/attachment/:attachmentId', attachmentDownloadUrl);
ciphersRouter.delete('/:id/attachment/:attachmentId', deleteAttachment);
// The web vault posts the delete as a form, and older clients use the POST.
ciphersRouter.post('/:id/attachment/:attachmentId/delete', deleteAttachment);

ciphersRouter.put('/:id/delete', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(ciphers)
    .set({ deletedDate: now, revisionDate: now })
    .where(and(eq(ciphers.id, cipher.id), cipherScope(cipher)))
    .run();

  // A move to the trash is SyncLoginDelete to the clients (upstream's
  // send_cipher_update with the delete type).
  await notifyUser(c.env, userId, {
    Type: 2,
    Payload: { Id: cipher.id, UserId: cipher.organizationId ? null : userId, OrganizationId: cipher.organizationId ?? null, RevisionDate: timestamp(now) },
    ContextId: c.get('deviceId') ?? null,
  });

  return c.text('');
});

ciphersRouter.put('/:id/restore', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(ciphers)
    .set({ deletedDate: null, revisionDate: now })
    .where(and(eq(ciphers.id, cipher.id), cipherScope(cipher)))
    .run();

  return c.text('');
});

ciphersRouter.put('/:id/archive', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(ciphers)
    .set({ revisionDate: now })
    .where(and(eq(ciphers.id, cipher.id), cipherScope(cipher)))
    .run();

  await db.insert(archives).values({
    userId,
    cipherId: cipher.id,
    archivedAt: now,
  }).onConflictDoNothing().run();

  return c.text('');
});

ciphersRouter.put('/:id/unarchive', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const userId = c.get('userId');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(ciphers)
    .set({ revisionDate: now })
    .where(and(eq(ciphers.id, cipher.id), cipherScope(cipher)))
    .run();

  await db.delete(archives)
    .where(and(eq(archives.userId, userId), eq(archives.cipherId, cipher.id)))
    .run();

  return c.text('');
});

/**
 * GET /api/ciphers/:id - Get a single cipher
 */
ciphersRouter.get('/:id', cipherAccessMiddleware(), async (c) => {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const context = await buildCipherContext(db, c.get('userId'), [cipher]);
  return c.json(serializeCipher(cipher, context));
});

/**
 * POST /api/ciphers/:id - Update a cipher
 * PUT /api/ciphers/:id - Update a cipher
 */
async function updateCipher(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const cipherId = c.req.param('id');
  const existing = c.get('cipher');
  if (!cipherId || !existing) {
    return c.json({ error: 'Cipher not found' }, 404);
  }
  const userId = c.get('userId');
  const body = await c.req.json<CipherBody>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  // The item has to be writable for the user (upstream's
  // `is_write_accessible_to_user`, cipher.rs:928): the owner of a personal
  // item, or a member whose collections grant write access. The administrative
  // routes answer with upstream's `CipherAccessScope::OrganizationAdmin` and
  // have already checked organization-wide authority.
  if (!c.get('cipherAdminScope')) {
    const access = await loadUserAccess(db, userId);
    const collectionIds = await cipherCollectionIds(db, existing.id);
    if (!cipherPermissions(existing, collectionIds, userId, access).edit) {
      return c.json({ error: 'Cipher is not write accessible' }, 400);
    }
  }

  // The item has to have been encrypted for the user making the change.
  if (body.encryptedFor && body.encryptedFor !== userId) {
    return c.json({ error: 'Cipher was not encrypted for the current user. Please try again.' }, 400);
  }

  // The client's copy may be out of date, and updating would lose changes.
  if (body.lastKnownRevisionDate) {
    const claimed = Date.parse(body.lastKnownRevisionDate);
    if (!Number.isNaN(claimed)) {
      const serverRevision = existing.revisionDate ?? now;
      if (serverRevision - Math.floor(claimed / 1000) > 1) {
        return c.json({
          error: 'The client copy of this cipher is out of date. Resync the client and try again.',
        }, 400);
      }
    }
  }

  const organizationId = body.organizationId ?? null;
  if (organizationId !== existing.organizationId) {
    return c.json({ error: 'Organization mismatch. Please resync the client before updating the cipher' }, 400);
  }

  const type = body.type ?? existing.type;
  const content = cipherTypeData(type, body as unknown as Record<string, unknown>);
  if (!content) {
    return c.json({ error: 'Invalid type' }, 400);
  }

  // The folder has to belong to the user.
  if (body.folderId) {
    const folder = await db.select({ id: folders.id })
      .from(folders)
      .where(and(eq(folders.id, body.folderId), eq(folders.userId, userId)))
      .get();
    if (!folder) {
      return c.json({ error: 'Invalid folder' }, 400);
    }
  }

  const collectionIds = body.collectionIds !== undefined && existing.organizationId
    ? parseCollectionIds(body.collectionIds)
    : null;

  if (collectionIds) {
    if (!await canAccessCollections(c.env, userId, existing.organizationId!, collectionIds, true)) {
      return c.json({ error: 'Insufficient collection permissions' }, 403);
    }
  }

  await db.update(ciphers)
    .set({
      type,
      name: content.name,
      notes: content.notes,
      fields: content.fields,
      data: content.data,
      passwordHistory: content.passwordHistory,
      revisionDate: now,
      reprompt: body.reprompt === 1 ? 1 : 0,
      key: body.key !== undefined ? body.key : existing.key,
    })
    .where(and(eq(ciphers.id, cipherId), cipherScope(existing)))
    .run();

  if (collectionIds) {
    await db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipherId)).run();
    for (const collectionId of collectionIds) {
      await db.insert(ciphersCollections).values({ cipherId, collectionId }).run();
    }
  }

  // The folder the item is in.
  if (body.folderId !== undefined && !existing.organizationId) {
    await db.delete(foldersCiphers).where(eq(foldersCiphers.cipherId, cipherId)).run();
    if (body.folderId) {
      await db.insert(foldersCiphers).values({
        folderId: body.folderId,
        cipherId: cipherId,
      }).run();
    }
  }

  // Whether the item is a favorite.
  if (body.favorite !== undefined) {
    const existingFavorite = await db.select({ cipherId: favorites.cipherId })
      .from(favorites)
      .where(and(eq(favorites.userId, userId), eq(favorites.cipherId, cipherId)))
      .get();

    if (body.favorite && !existingFavorite) {
      await db.insert(favorites).values({ userId, cipherId }).run();
    } else if (!body.favorite && existingFavorite) {
      await db.delete(favorites)
        .where(and(eq(favorites.userId, userId), eq(favorites.cipherId, cipherId)))
        .run();
    }
  }

  // Whether the item is put away.
  if (body.archivedDate !== undefined) {
    await db.delete(archives)
      .where(and(eq(archives.userId, userId), eq(archives.cipherId, cipherId)))
      .run();

    if (body.archivedDate) {
      const archivedAt = Date.parse(body.archivedDate);
      if (!Number.isNaN(archivedAt)) {
        await db.insert(archives).values({
          userId,
          cipherId,
          archivedAt: Math.floor(archivedAt / 1000),
        }).run();
      }
    }
  }

  const stored = await db.select().from(ciphers).where(eq(ciphers.id, cipherId)).get();
  const context = await buildCipherContext(db, userId, [stored!]);
  await notifyUser(c.env, userId, {
    Type: 0, // SyncCipherUpdate
    Payload: {
      Id: cipherId,
      UserId: existing.organizationId ? null : userId,
      OrganizationId: existing.organizationId ?? null,
      RevisionDate: timestamp(stored!.revisionDate ?? now),
    },
    ContextId: c.get('deviceId') ?? null,
  });
  return c.json(serializeCipher(stored!, context));
}

ciphersRouter.post('/:id', cipherAccessMiddleware(), updateCipher);
ciphersRouter.put('/:id', cipherAccessMiddleware(), updateCipher);

/**
 * PUT /api/ciphers/:id/delete - Soft delete (move to trash)
 */

/**
 * POST /api/ciphers/:id/delete - Hard delete
 * DELETE /api/ciphers/:id - Hard delete
 */
async function hardDeleteCipher(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const cipher = c.get('cipher');
  if (!cipher) {
    return c.json({ error: 'Cipher not found' }, 404);
  }
  const db = getDb(c.env);

  await deleteCipherFiles(c.env, cipher.id);
  await deleteCipherRows(db, cipher.id);

  return c.text('');
}

ciphersRouter.post('/:id/delete', cipherAccessMiddleware(), hardDeleteCipher);
ciphersRouter.delete('/:id', cipherAccessMiddleware(), hardDeleteCipher);

/**
 * DELETE /api/ciphers - Delete multiple personal ciphers
 *
 * Upstream's `delete_cipher_selected` is a permanent delete with the same
 * per-item write check as the bulk routes above (ciphers.rs:2222), so it is
 * answered here the same way.
 */
ciphersRouter.delete('/', (c) => bulkDelete(c, true));

/**
 * PUT|POST /api/ciphers/:id/share - Share a cipher with an organization
 *
 * The body is the item wrapped in `cipher` plus `collectionIds`, as upstream's
 * `ShareCipherData` (ciphers.rs:1408); the older flat body is accepted too.
 */
async function shareCipher(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const cipher = c.get('cipher');
  const raw = c.get('requestBody') as Record<string, unknown>;
  const body: CipherBody = {
    ...(raw as CipherBody),
    ...unwrapShareBody(raw),
  };
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const cipherId = cipher?.id ?? body.id;
  if (!cipherId) {
    return c.json({ error: 'Cipher ID required' }, 400);
  }

  if (!body.organizationId) {
    return c.json({ error: 'Cipher OrganizationId is required.' }, 400);
  }

  const collectionIds = parseCollectionIds(body.collectionIds);
  if (collectionIds.length === 0) {
    return c.json({ error: 'You must select at least one collection.' }, 400);
  }
  if (!await canAccessCollections(c.env, userId, body.organizationId, collectionIds, true)) {
    return c.json({ error: 'Insufficient collection permissions' }, 403);
  }

  const existing = cipher ?? await db.select().from(ciphers).where(eq(ciphers.id, cipherId)).get();
  if (!existing) {
    return c.json({ error: 'Cipher not found' }, 404);
  }

  await db.update(ciphers)
    .set({
      organizationId: body.organizationId,
      revisionDate: now,
      userId: null,
    })
    .where(and(eq(ciphers.id, cipherId), cipherScope(existing)))
    .run();

  await db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipherId)).run();
  for (const collectionId of collectionIds) {
    await db.insert(ciphersCollections).values({ cipherId, collectionId }).run();
  }

  return c.json({});
}

/**
 * Read the item out of a share body, which wraps it in `cipher` (or `Cipher`,
 * as the older clients send it). A body without a wrapper is returned as is.
 */
function unwrapShareBody(raw: Record<string, unknown>): Partial<CipherBody> {
  const inner = raw['cipher'] ?? raw['Cipher'];
  if (typeof inner !== 'object' || inner === null || Array.isArray(inner)) {
    return {};
  }
  const item = inner as Record<string, unknown>;
  const organizationId = item['organizationId'] ?? item['organizationID'];
  return {
    ...(item as Partial<CipherBody>),
    organizationId: typeof organizationId === 'string' ? organizationId : undefined,
  };
}


/**
 * POST /api/ciphers/:id/collections - Update cipher collections
 * PUT /api/ciphers/:id/collections - Update cipher collections
 */
async function updateCipherCollections(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const cipher = c.get('cipher');
  if (!cipher) {
    return c.json({ error: 'Cipher not found' }, 404);
  }
  const body = c.get('requestBody') as CipherBody;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  if (!cipher.organizationId || body.organizationId !== cipher.organizationId) {
    return c.json({ error: 'Organization mismatch. Please resync the client.' }, 400);
  }

  const collectionIds = parseCollectionIds(body.collectionIds);
  if (!await canAccessCollections(c.env, userId, cipher.organizationId, collectionIds, true)) {
    return c.json({ error: 'Insufficient collection permissions' }, 403);
  }

  await db.update(ciphers)
    .set({ revisionDate: now })
    .where(and(eq(ciphers.id, cipher.id), cipherScope(cipher)))
    .run();

  await db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipher.id)).run();
  for (const collectionId of collectionIds) {
    await db.insert(ciphersCollections).values({ cipherId: cipher.id, collectionId }).run();
  }

  return c.json({});
}

/**
 * PUT|POST /api/ciphers/:id/collections_v2 — the collections update, wrapped in
 * an `optionalCipherDetails` answer (src/api/core/ciphers.rs:1167).
 */
async function updateCipherCollectionsV2(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const response = await updateCipherCollections(c);
  if (response.status !== 200) return response;
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const context = await buildCipherContext(db, c.get('userId'), [cipher]);
  return c.json({
    object: 'optionalCipherDetails',
    unavailable: false,
    cipher: serializeCipher(cipher, context),
  });
}

/**
 * PUT /api/ciphers/:id/shared-folders — Bitwarden's newer name for
 * collections (src/api/core/ciphers.rs:1254). The body says `sharedFolderIds`
 * and the answer carries both keys.
 *
 * Upstream always answers the wrapped `optionalCipherDetails` shape for
 * `shared-folders_v2` and the plain cipher for `shared-folders`; both are
 * provided here.
 */
async function updateSharedFolders(c: Context<{ Bindings: Env; Variables: Variables }>) {
  return updateSharedFoldersImpl(c, false);
}

/** The v2 variant: same as `shared-folders`, answered like `collections_v2`. */
async function updateSharedFoldersV2(c: Context<{ Bindings: Env; Variables: Variables }>) {
  return updateSharedFoldersImpl(c, true);
}

async function updateSharedFoldersImpl(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  wrap: boolean,
) {
  const body = await c.req.json<Record<string, unknown>>().catch((): Record<string, unknown> => ({}));
  const ids = body['sharedFolderIds'] ?? body['collectionIds'];
  const normalized: CipherBody = {
    organizationId: typeof body['organizationId'] === 'string' ? body['organizationId'] : undefined,
    collectionIds: Array.isArray(ids) ? ids.filter((id): id is string => typeof id === 'string') : [],
  };
  c.set('requestBody', normalized);

  const response = await updateCipherCollections(c);
  if (response.status !== 200) return response;

  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const context = await buildCipherContext(db, c.get('userId'), [cipher]);
  const serialized = serializeCipher(cipher, context);
  serialized['sharedFolderIds'] = serialized['collectionIds'];
  if (wrap) {
    return c.json({ object: 'optionalCipherDetails', unavailable: false, cipher: serialized });
  }
  return c.json(serialized);
}


/**
 * PUT /api/ciphers/:id/restore - Restore from trash
 */

/**
 * PUT /api/ciphers/:id/archive - Put the item away
 */

/**
 * PUT /api/ciphers/:id/unarchive - Take the item out of the archive
 */

/** The rows that point at an item, which have to go before it does. */
async function deleteCipherRows(db: ReturnType<typeof getDb>, cipherId: string): Promise<void> {
  await db.delete(favorites).where(eq(favorites.cipherId, cipherId)).run();
  await db.delete(archives).where(eq(archives.cipherId, cipherId)).run();
  await db.delete(foldersCiphers).where(eq(foldersCiphers.cipherId, cipherId)).run();
  await db.delete(ciphersCollections).where(eq(ciphersCollections.cipherId, cipherId)).run();
  // The attachment rows come before the item they point at. Their files in R2
  // are removed by the caller, which has the env to reach the bucket.
  await db.delete(attachments).where(eq(attachments.cipherId, cipherId)).run();
  await db.delete(ciphers).where(eq(ciphers.id, cipherId)).run();
}

/** Remove the attachment files of an item from R2, without failing the request. */
async function deleteCipherFiles(env: Env, cipherId: string): Promise<void> {
  const db = getDb(env);
  const rows = await db.select({ id: attachments.id }).from(attachments)
    .where(eq(attachments.cipherId, cipherId)).all();
  for (const row of rows) {
    await deleteAttachmentFile(env, cipherId, row.id);
  }
}

function cipherScope(cipher: typeof ciphers.$inferSelect) {
  return cipher.organizationId
    ? eq(ciphers.organizationId, cipher.organizationId)
    : eq(ciphers.userId, cipher.userId!);
}

// ---------------------------------------------------------------------------
// Bulk operations, partial updates and the administrative routes
// ---------------------------------------------------------------------------

/** A body that names items, as upstream's `CipherIdsData` (ciphers.rs:2605). */
interface CipherIdsBody {
  ids?: string[];
}

/** What a client may change with a partial update (upstream's `PartialCipherData`). */
interface PartialCipherBody {
  folderId?: string | null;
  favorite?: boolean;
}

/** Whether a confirmed membership may act on every item of its organization. */
function isOrgAdmin(membership: { type: number; accessAll: number | null }): boolean {
  return membership.type === MEMBERSHIP_TYPE_OWNER
    || membership.type === MEMBERSHIP_TYPE_ADMIN
    || membership.accessAll === 1;
}

/**
 * A middleware that resolves an item for an administrative route.
 *
 * Upstream's administrative routes run the same access check with
 * `CipherAccessScope::OrganizationAdmin`, which reaches every item of an
 * organization for a member with organization-wide cipher authority. A
 * personal item is still reachable by its owner (upstream's
 * `get_access_restrictions` answers for an owned item regardless of scope).
 */
function orgAdminCipherMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }>, next: () => Promise<void>) => {
    const userId = c.get('userId');
    const cipherId = c.req.param('id');
    if (!cipherId) return c.json({ error: 'Cipher ID required' }, 400);

    const db = getDb(c.env);
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, cipherId)).get();
    if (!cipher) return c.json({ error: 'Cipher not found' }, 404);

    if (cipher.organizationId) {
      const membership = await getConfirmedMembership(c.env, userId, cipher.organizationId);
      if (!membership || !isOrgAdmin(membership)) {
        return c.json({ error: 'Cipher not found' }, 404);
      }
      c.set('orgId', cipher.organizationId);
      c.set('orgRole', membership.type);
    } else if (cipher.userId !== userId) {
      return c.json({ error: 'Cipher not found' }, 404);
    }

    c.set('cipher', cipher);
    c.set('cipherAdminScope', true);
    await next();
  };
}

/** The middleware of the Admin Console's item list: full organization access is required. */
function orgAdminListMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }>, next: () => Promise<void>) => {
    const userId = c.get('userId');
    const orgId = c.req.query('organizationId');
    if (!orgId) return c.json({ error: 'Organization ID required' }, 400);

    const membership = await getConfirmedMembership(c.env, userId, orgId);
    if (!membership) return c.json({ error: 'Organization not found' }, 404);
    if (!isOrgAdmin(membership)) {
      return c.json({ error: 'Resource not found.', detail: 'User does not have full access' }, 404);
    }

    c.set('orgId', orgId);
    c.set('orgRole', membership.type);
    await next();
  };
}

/** Upstream's `send_user_update(UpdateType::SyncCiphers)` for a multi-item change. */
async function notifySyncCiphers(c: Context<{ Bindings: Env; Variables: Variables }>): Promise<void> {
  await notifyUser(c.env, c.get('userId'), {
    Type: 4, // SyncCiphers
    Payload: { UserId: c.get('userId'), Date: timestamp(Math.floor(Date.now() / 1000)) },
    ContextId: c.get('deviceId') ?? null,
  });
}

/** The items a bulk request names, in the order the client listed them. */
async function requestedCipherIds(c: Context<{ Bindings: Env; Variables: Variables }>): Promise<string[]> {
  const body = await c.req.json<CipherIdsBody>().catch(() => ({} as CipherIdsBody));
  return Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string') : [];
}

/** Set or clear the user's folder link for an item (upstream's `move_to_folder`). */
async function setCipherFolder(
  db: ReturnType<typeof getDb>,
  userId: string,
  cipherId: string,
  folderId: string | null,
): Promise<void> {
  const owned = (await db.select({ id: folders.id }).from(folders)
    .where(eq(folders.userId, userId)).all()).map((folder) => folder.id);
  if (owned.length > 0) {
    await db.delete(foldersCiphers)
      .where(and(eq(foldersCiphers.cipherId, cipherId), inArray(foldersCiphers.folderId, owned)))
      .run();
  }
  if (folderId) {
    await db.insert(foldersCiphers).values({ folderId, cipherId }).run();
  }
}

/** Set or clear the user's favorite mark on an item. */
async function setCipherFavorite(
  db: ReturnType<typeof getDb>,
  userId: string,
  cipherId: string,
  favorite: boolean,
): Promise<void> {
  const existing = await db.select({ cipherId: favorites.cipherId }).from(favorites)
    .where(and(eq(favorites.userId, userId), eq(favorites.cipherId, cipherId)))
    .get();
  if (favorite && !existing) {
    await db.insert(favorites).values({ userId, cipherId }).run();
  } else if (!favorite && existing) {
    await db.delete(favorites)
      .where(and(eq(favorites.userId, userId), eq(favorites.cipherId, cipherId)))
      .run();
  }
}

/**
 * PUT|DELETE /api/ciphers — a permanent delete (upstream `HardMulti`)
 * POST /api/ciphers/delete — a permanent delete
 * PUT /api/ciphers/delete — a move to the trash (upstream `SoftMulti`)
 *
 * Each named item has to exist and be writable by the user, exactly as
 * upstream's `delete_cipher_by_uuid` checks (ciphers.rs:2547).
 */
async function bulkDelete(c: Context<{ Bindings: Env; Variables: Variables }>, hard: boolean) {
  const userId = c.get('userId');
  const ids = await requestedCipherIds(c);
  const db = getDb(c.env);
  const access = await loadUserAccess(db, userId);
  const now = Math.floor(Date.now() / 1000);

  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, id)).get();
    if (!cipher) return c.json({ error: 'Cipher not found' }, 404);

    const collectionIds = await cipherCollectionIds(db, cipher.id);
    if (!cipherPermissions(cipher, collectionIds, userId, access).edit) {
      return c.json({ error: "Cipher can't be deleted by user" }, 400);
    }

    if (hard) {
      await deleteCipherFiles(c.env, cipher.id);
      await deleteCipherRows(db, cipher.id);
    } else {
      await db.update(ciphers).set({ deletedDate: now, revisionDate: now })
        .where(eq(ciphers.id, cipher.id)).run();
    }
  }

  await notifySyncCiphers(c);
  return c.text('');
}

/**
 * PUT /api/ciphers/restore and /api/ciphers/restore-admin — take items out of
 * the trash (upstream `restore_multiple_ciphers`, ciphers.rs:2678).
 *
 * The user scope needs write access; the administrative scope needs
 * organization-wide cipher authority.
 */
async function bulkRestore(c: Context<{ Bindings: Env; Variables: Variables }>, admin: boolean) {
  const userId = c.get('userId');
  const ids = await requestedCipherIds(c);
  const db = getDb(c.env);
  const access = await loadUserAccess(db, userId);
  const now = Math.floor(Date.now() / 1000);
  const restored: Array<typeof ciphers.$inferSelect> = [];

  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, id)).get();
    if (!cipher) return c.json({ error: 'Cipher not found' }, 404);

    const collectionIds = await cipherCollectionIds(db, cipher.id);
    const allowed = admin
      ? await canReachCipherAdmin(c.env, db, cipher, userId)
      : cipherPermissions(cipher, collectionIds, userId, access).edit;
    if (!allowed) return c.json({ error: "Cipher can't be restored by user" }, 400);

    await db.update(ciphers).set({ deletedDate: null, revisionDate: now })
      .where(eq(ciphers.id, cipher.id)).run();
    restored.push({ ...cipher, deletedDate: null, revisionDate: now });
  }

  await notifySyncCiphers(c);
  const context = await buildCipherContext(db, userId, restored);
  return c.json({
    data: restored.map((cipher) => serializeCipher(cipher, context)),
    object: 'list',
    continuationToken: null,
  });
}

/**
 * PUT /api/ciphers/archive and /api/ciphers/unarchive — put items away or take
 * them out of the archive (upstream `archive_multiple_ciphers`, ciphers.rs:2821).
 *
 * Archiving is per user, so read access is enough; it does not change the item.
 */
async function bulkArchive(c: Context<{ Bindings: Env; Variables: Variables }>, mode: 'archive' | 'unarchive') {
  const userId = c.get('userId');
  const ids = await requestedCipherIds(c);
  const db = getDb(c.env);
  const access = await loadUserAccess(db, userId);
  const now = Math.floor(Date.now() / 1000);
  const changed: Array<typeof ciphers.$inferSelect> = [];

  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, id)).get();
    if (!cipher) return c.json({ error: 'Cipher not found' }, 404);

    const collectionIds = await cipherCollectionIds(db, cipher.id);
    if (!canReachCipherWithAccess(cipher, collectionIds, userId, access)) {
      return c.json({ error: 'Cipher is not accessible for the current user' }, 400);
    }

    await db.update(ciphers).set({ revisionDate: now }).where(eq(ciphers.id, cipher.id)).run();
    if (mode === 'archive') {
      await db.insert(archives).values({ userId, cipherId: cipher.id, archivedAt: now })
        .onConflictDoNothing().run();
    } else {
      await db.delete(archives)
        .where(and(eq(archives.userId, userId), eq(archives.cipherId, cipher.id)))
        .run();
    }
    changed.push(cipher);
  }

  await notifySyncCiphers(c);
  const context = await buildCipherContext(db, userId, changed);
  return c.json({
    data: changed.map((cipher) => serializeCipher(cipher, context)),
    object: 'list',
    continuationToken: null,
  });
}

/**
 * PUT|POST /api/ciphers/move — move items into a folder, or out of every folder
 * when `folderId` is null (upstream `move_cipher_selected`, ciphers.rs:2350).
 *
 * Only the items the user can see are moved; if any named item was not among
 * them the request fails after the move, with upstream's message.
 */
async function moveCiphers(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const body = await c.req.json<{ folderId?: string | null; ids?: string[] }>()
    .catch(() => ({} as { folderId?: string | null; ids?: string[] }));
  const ids = Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string') : [];
  const folderId = typeof body.folderId === 'string' && body.folderId ? body.folderId : null;
  const db = getDb(c.env);

  if (folderId) {
    const folder = await db.select({ id: folders.id }).from(folders)
      .where(and(eq(folders.id, folderId), eq(folders.userId, userId)))
      .get();
    if (!folder) return c.json({ error: 'Invalid folder' }, 400);
  }

  const access = await loadUserAccess(db, userId);
  let moved = 0;
  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, id)).get();
    if (!cipher) continue;

    const collectionIds = await cipherCollectionIds(db, cipher.id);
    if (!canReachCipherWithAccess(cipher, collectionIds, userId, access)) continue;

    await setCipherFolder(db, userId, cipher.id, folderId);
    await db.update(ciphers).set({ revisionDate: Math.floor(Date.now() / 1000) })
      .where(eq(ciphers.id, cipher.id)).run();
    moved += 1;
  }

  await notifySyncCiphers(c);
  if (moved !== ids.length) {
    return c.json({ error: `Not all ciphers are moved! ${moved} of the selected ${ids.length} were moved.` }, 400);
  }
  return c.text('');
}

/**
 * PUT|POST /api/ciphers/:id/partial — change only the folder and the favorite
 * mark, which a member may do even on an item they can only read
 * (upstream `put_cipher_partial`, ciphers.rs:1105).
 */
async function partialCipher(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const cipher = c.get('cipher')!;
  const body = await c.req.json<PartialCipherBody>().catch(() => ({} as PartialCipherBody));
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const folderId = typeof body.folderId === 'string' && body.folderId ? body.folderId : null;
  if (folderId) {
    const folder = await db.select({ id: folders.id }).from(folders)
      .where(and(eq(folders.id, folderId), eq(folders.userId, userId)))
      .get();
    if (!folder) return c.json({ error: 'Invalid folder' }, 400);
  }
  if (body.folderId !== undefined) {
    await setCipherFolder(db, userId, cipher.id, folderId);
  }
  if (typeof body.favorite === 'boolean') {
    await setCipherFavorite(db, userId, cipher.id, body.favorite);
  }

  await db.update(ciphers).set({ revisionDate: now }).where(eq(ciphers.id, cipher.id)).run();
  const context = await buildCipherContext(db, userId, [{ ...cipher, revisionDate: now }]);
  await notifyUser(c.env, userId, {
    Type: 0, // SyncCipherUpdate
    Payload: {
      Id: cipher.id,
      UserId: cipher.organizationId ? null : userId,
      OrganizationId: cipher.organizationId ?? null,
      RevisionDate: timestamp(now),
    },
    ContextId: c.get('deviceId') ?? null,
  });
  return c.json(serializeCipher({ ...cipher, revisionDate: now }, context));
}

/**
 * Whether a user reaches an item with upstream's administrative scope: the
 * owner of a personal item, or a member of the item's organization who is a
 * confirmed owner, admin, or has organization-wide access. `getConfirmedMembership`
 * only returns a confirmed, enabled membership of an enabled organization
 * (upstream's `OrgMemberHeaders`), so no extra status check is needed here.
 */
async function canReachCipherAdmin(
  env: Env,
  _db: ReturnType<typeof getDb>,
  cipher: typeof ciphers.$inferSelect,
  userId: string,
): Promise<boolean> {
  if (!cipher.organizationId) return cipher.userId === userId;
  const membership = await getConfirmedMembership(env, userId, cipher.organizationId);
  return membership !== undefined && isOrgAdmin(membership);
}

/**
 * GET /api/ciphers/:id/admin — an item as the Admin Console sees it
 * (upstream `get_cipher_admin`, ciphers.rs:252).
 */
async function adminCipherView(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const context = await buildCipherContext(db, c.get('userId'), [cipher]);
  return c.json(serializeCipher(cipher, context));
}

/**
 * PUT|POST /api/ciphers/:id/admin — change an organization item from the Admin
 * Console (upstream `put_cipher_admin`, ciphers.rs:1008). The update itself is
 * the member one; only the access check differs.
 */
async function updateCipherAdmin(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const existing = c.get('cipher')!;
  if (!existing.organizationId) {
    return c.json({ error: 'Cipher is not an organization cipher' }, 404);
  }
  return updateCipher(c);
}

/**
 * PUT /api/ciphers/:id/delete-admin — move an item to the trash
 * POST|DELETE /api/ciphers/:id/delete-admin, DELETE /api/ciphers/:id/admin —
 * delete it permanently (upstream `delete-cipher-*`, ciphers.rs:2159-2220).
 */
async function orgAdminSingleDelete(c: Context<{ Bindings: Env; Variables: Variables }>, hard: boolean) {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  if (hard) {
    await deleteCipherFiles(c.env, cipher.id);
    await deleteCipherRows(db, cipher.id);
  } else {
    await db.update(ciphers).set({ deletedDate: now, revisionDate: now })
      .where(eq(ciphers.id, cipher.id)).run();
  }
  await notifySyncCiphers(c);
  return c.text('');
}

/** PUT /api/ciphers/:id/restore-admin — take an item out of the trash. */
async function adminRestoreCipher(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const cipher = c.get('cipher')!;
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(ciphers).set({ deletedDate: null, revisionDate: now })
    .where(eq(ciphers.id, cipher.id)).run();
  const context = await buildCipherContext(db, c.get('userId'), [{ ...cipher, deletedDate: null, revisionDate: now }]);
  return c.json(serializeCipher({ ...cipher, deletedDate: null, revisionDate: now }, context));
}

/** An item as an organization sync lists it, without the per-user fields. */

/**
 * GET /api/ciphers/organization-details — every item of an organization, for
 * the Admin Console (upstream `get_org_details`, organizations.rs:975). The
 * `includeMemberItems` flag is accepted but cf_src has no per-member My Items
 * collections, so every organization item is listed either way.
 *
 * Like upstream's organization sync, the response leaves out the fields that
 * belong to one user (folder, favorite, archive, edit and view permissions).
 */
async function organizationDetails(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const orgId = c.get('orgId')!;
  const db = getDb(c.env);
  const userId = c.get('userId');

  const rows = await db.select().from(ciphers)
    .where(eq(ciphers.organizationId, orgId))
    .all();
  const context = await buildCipherContext(db, userId, rows);
  return c.json({
    data: rows.map((cipher) => stripUserFields(serializeCipher(cipher, context))),
    object: 'list',
    continuationToken: null,
  });
}

/**
 * GET /api/ciphers/organization-details/assigned — the items a member can use
 * in the Admin Console, plus the organization's unassigned items when they may
 * edit every collection (upstream organizations.rs:1036).
 */
async function assignedOrganizationDetails(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  orgId: string,
) {
  const userId = c.get('userId');
  const db = getDb(c.env);
  const access = await loadUserAccess(db, userId);

  const visible = (await findVisibleCiphers(db, userId))
    .filter((cipher) => cipher.organizationId === orgId);
  const context = await buildCipherContext(db, userId, visible);
  const data = visible.map((cipher) => serializeCipher(cipher, context));

  const membership = access.memberships.get(orgId);
  if (membership && canEditAnyCollection(membership)) {
    const assigned = new Set(visible.map((cipher) => cipher.id));
    const inCollection = new Set(
      (await db.select({ cipherId: ciphersCollections.cipherId }).from(ciphersCollections)
        .innerJoin(ciphers, eq(ciphers.id, ciphersCollections.cipherId))
        .where(eq(ciphers.organizationId, orgId))
        .all()).map((row) => row.cipherId),
    );
    const orgCiphers = await db.select().from(ciphers).where(eq(ciphers.organizationId, orgId)).all();
    const unassigned = orgCiphers.filter((cipher) => !inCollection.has(cipher.id) && !assigned.has(cipher.id));
    const unassignedContext = await buildCipherContext(db, userId, unassigned);
    for (const cipher of unassigned) {
      data.push(stripUserFields(serializeCipher(cipher, unassignedContext)));
    }
  }

  return c.json({ data, object: 'list', continuationToken: null });
}

/** Remove the fields only a personal sync carries (upstream's organization sync). */
function stripUserFields(cipher: Record<string, unknown>): Record<string, unknown> {
  for (const field of ['folderId', 'favorite', 'archivedDate', 'edit', 'viewPassword', 'permissions']) {
    delete cipher[field];
  }
  return cipher;
}

/**
 * DELETE /ciphers/admin, POST|PUT /ciphers/delete-admin — the bulk delete with
 * organization-wide cipher authority (src/api/core/ciphers.rs:2255-2310).
 */
async function bulkAdminDelete(c: Context<{ Bindings: Env; Variables: Variables }>, hard: boolean) {
  const userId = c.get('userId');
  const ids = await requestedCipherIds(c);
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(eq(ciphers.id, id)).get();
    if (!cipher) return c.json({ error: 'Cipher not found' }, 404);
    if (!await canReachCipherAdmin(c.env, db, cipher, userId)) {
      return c.json({ error: "Cipher can't be deleted by user" }, 400);
    }

    if (hard) {
      await deleteCipherFiles(c.env, cipher.id);
      await deleteCipherRows(db, cipher.id);
    } else {
      await db.update(ciphers).set({ deletedDate: now, revisionDate: now })
        .where(eq(ciphers.id, cipher.id)).run();
    }
  }

  await notifySyncCiphers(c);
  return c.text('');
}

/**
 * POST /ciphers/bulk-shared-folders and /ciphers/bulk-collections — put several
 * items into (or take them out of) collections at once
 * (src/api/core/organizations.rs:2429-2540).
 *
 * Each item has to be in an editable collection for the user, and every
 * collection has to belong to the same organization.
 */
async function bulkShare(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const raw = await c.req.json<Record<string, unknown>>().catch((): Record<string, unknown> => ({}));
  const organizationId = typeof raw['organizationId'] === 'string' ? raw['organizationId'] : null;
  const removeCollections = raw['removeCollections'] === true || raw['removeSharedFolders'] === true;
  const collectionIds = parseCollectionIds(raw['collectionIds'] ?? raw['sharedFolderIds']);
  const ids = Array.isArray(raw['cipherIds'])
    ? raw['cipherIds'].filter((id): id is string => typeof id === 'string')
    : [];
  if (!organizationId) return c.json({ error: 'Organization ID required' }, 400);

  const db = getDb(c.env);
  if (!await canAccessCollections(c.env, userId, organizationId, collectionIds, true)) {
    return c.json({ error: 'Resource not found', detail: 'User does not have access to a collection' }, 404);
  }

  const access = await loadUserAccess(db, userId);
  const orgCollections = (await db.select({ id: collections.id }).from(collections)
    .where(eq(collections.orgId, organizationId)).all()).map((collection) => collection.id);
  const allowed = new Set(orgCollections);
  if (collectionIds.some((id) => !allowed.has(id))) {
    return c.json({ error: 'Resource not found', detail: 'User does not have access to a collection' }, 404);
  }

  for (const id of ids) {
    const cipher = await db.select().from(ciphers).where(and(
      eq(ciphers.id, id),
      eq(ciphers.organizationId, organizationId),
    )).get();
    // A cipher that is gone or not in this organization is skipped, as upstream.
    if (!cipher) continue;

    const cipherCollectionIds = await cipherCollectionIdsOf(db, cipher.id);
    if (!cipherPermissions(cipher, cipherCollectionIds, userId, access).edit) continue;

    for (const collectionId of collectionIds) {
      if (removeCollections) {
        await db.delete(ciphersCollections).where(and(
          eq(ciphersCollections.cipherId, cipher.id),
          eq(ciphersCollections.collectionId, collectionId),
        )).run();
      } else {
        await db.insert(ciphersCollections).values({ cipherId: cipher.id, collectionId })
          .onConflictDoNothing().run();
      }
    }
    await db.update(ciphers).set({ revisionDate: Math.floor(Date.now() / 1000) })
      .where(eq(ciphers.id, cipher.id)).run();
  }

  await notifySyncCiphers(c);
  return c.text('');
}

/** The collections an item is in. */
async function cipherCollectionIdsOf(db: ReturnType<typeof getDb>, cipherId: string): Promise<string[]> {
  const rows = await db.select({ collectionId: ciphersCollections.collectionId })
    .from(ciphersCollections)
    .where(eq(ciphersCollections.cipherId, cipherId))
    .all();
  return rows.map((row) => row.collectionId);
}

export default ciphersRouter;
