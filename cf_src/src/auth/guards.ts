import { Context, Next } from 'hono';
import { Env, Variables } from '../env';
import { verifyJWT, loadOrCreateRSAKeys, ISSUERS } from './jwt';
import { getDb } from '../db';
import { users, usersOrganizations, organizations, ciphers, collections, ciphersCollections, collectionsGroups, groups, groupsUsers, devices, usersCollections } from '../db/schema';
import { MEMBERSHIP_STATUS_CONFIRMED } from '../db/membership';
import { eq, and, inArray } from 'drizzle-orm';
import { canReachCipherWithAccess, loadUserAccess } from '../api/cipher-access';

export { rateLimitMiddleware } from './rate-limit';

/**
 * Extract client type from User-Agent header
 */
function extractClientType(userAgent: string): string {
  const ua = userAgent.toLowerCase();
  if (ua.includes('bitwarden_web')) return 'web';
  if (ua.includes('bitwarden_desktop')) return 'desktop';
  if (ua.includes('bitwarden_android') || ua.includes('bitwarden_ios')) return 'mobile';
  if (ua.includes('bitwarden_browser')) return 'browser';
  if (ua.includes('vaultwarden')) return 'vaultwarden';
  return 'other';
}

/**
 * Extract client version from User-Agent header
 */
function extractClientVersion(userAgent: string): string {
  const match = userAgent.match(/version\/(\d+\.\d+\.\d+)/i);
  return match ? match[1]! : '0.0.0';
}

/**
 * Main authentication middleware - validates Bearer token and attaches user/device to context
 *
 * Upstream (src/auth.rs:700) checks the device and the security stamp on
 * every request: the device the token names has to exist and belong to the
 * user, and the security stamp has to match the one on file. A token that
 * carries neither is refused outright.
 *
 * That is what makes a revoked session actually revoked: a password change,
 * an administrator suspending the account, or the account being deleted all
 * take effect on the tokens that were already handed out.
 */
export function authMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const authHeader = c.req.header('Authorization');
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return c.json({ error: 'Unauthorized' }, 401);
    }

    const token = authHeader.substring(7);
    const env = c.env;

    try {
      const keyPair = await loadOrCreateRSAKeys(env.KV);
      const payload = await verifyJWT(token, keyPair.publicKey);

      if (!payload.sub || typeof payload.email !== 'string' || payload.email === '') {
        return c.json({ error: 'Invalid token' }, 401);
      }

      // A token without a security stamp cannot be checked against the
      // account, so it is not accepted.
      if (typeof payload.security_stamp !== 'string' || payload.security_stamp === '') {
        return c.json({ error: 'Invalid token' }, 401);
      }

      const db = getDb(env);
      const user = await db.select().from(users).where(eq(users.id, payload.sub)).get();
      if (!user) {
        return c.json({ error: 'User not found' }, 401);
      }
      if (user.securityStamp !== payload.security_stamp) {
        return c.json({ error: 'Security stamp mismatch' }, 401);
      }

      // A token that names a device must name one that still exists and
      // belongs to this user. A token without a device is only issued to the
      // organization API key grant, which has no device of its own.
      const deviceId = typeof payload.device === 'string' ? payload.device : null;
      if (deviceId) {
        const device = await db.select({ id: devices.id })
          .from(devices)
          .where(and(eq(devices.id, deviceId), eq(devices.userId, payload.sub)))
          .get();
        if (!device) {
          return c.json({ error: 'Invalid device id' }, 401);
        }
        c.set('deviceId', deviceId);
      }

      const userAgent = c.req.header('User-Agent') || '';

      c.set('userId', payload.sub);
      c.set('userEmail', payload.email);
      c.set('clientType', extractClientType(userAgent));
      c.set('clientVersion', extractClientVersion(userAgent));

      await next();
    } catch (error) {
      return c.json({ error: 'Invalid token' }, 401);
    }
  };
}

/**
 * Admin middleware - requires admin role
 */
export function adminMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    // For now, check if ADMIN_TOKEN is set and compare
    // In production, this should use proper admin role checking
    const adminToken = c.req.header('Authorization')?.substring(7);
    if (!adminToken) {
      return c.json({ error: 'Unauthorized' }, 401);
    }

    // Check if it's a valid admin JWT or admin token
    try {
      const env = c.env;
      const keyPair = await loadOrCreateRSAKeys(env.KV);
      const payload = await verifyJWT(adminToken, keyPair.publicKey, ISSUERS.ADMIN);

      // Admin token verified
      await next();
    } catch {
      // Check if it matches the ADMIN_TOKEN env var
      if (c.env.ADMIN_TOKEN && adminToken === c.env.ADMIN_TOKEN) {
        await next();
      } else {
        return c.json({ error: 'Forbidden' }, 403);
      }
    }
  };
}

export async function getConfirmedMembership(env: Env, userId: string, orgId: string) {
  const row = await getDb(env).select({
    id: usersOrganizations.id,
    userId: usersOrganizations.userId,
    organizationId: usersOrganizations.organizationId,
    accessAll: usersOrganizations.accessAll,
    accessSecretManager: usersOrganizations.accessSecretManager,
    type: usersOrganizations.type,
    status: usersOrganizations.status,
    enabled: usersOrganizations.enabled,
    externalId: usersOrganizations.externalId,
    key: usersOrganizations.key,
    hasPassword: usersOrganizations.hasPassword,
    confirmed: usersOrganizations.confirmed,
    createdAt: usersOrganizations.createdAt,
    updatedAt: usersOrganizations.updatedAt,
  }).from(usersOrganizations)
    .innerJoin(organizations, eq(organizations.id, usersOrganizations.organizationId))
    .where(and(
      eq(usersOrganizations.userId, userId),
      eq(usersOrganizations.organizationId, orgId),
      eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
      eq(usersOrganizations.enabled, 1),
      eq(organizations.enabled, 1)
    )).get();
  return row;
}

/**
 * Organization member middleware. A path parameter always takes precedence over a client header.
 */
export function orgMemberMiddleware(allowedRoles: number[] = [0, 1, 2, 3, 4], explicitOrgId?: string) {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const userId = c.get('userId');
    const orgId = explicitOrgId || c.req.param('orgId') || c.req.param('id') || c.req.header('organization-id');

    if (!orgId) {
      return c.json({ error: 'Organization ID required' }, 400);
    }

    const membership = await getConfirmedMembership(c.env, userId, orgId);
    if (!membership) {
      return c.json({ error: 'Not an organization member' }, 403);
    }

    if (!allowedRoles.includes(membership.type)) {
      return c.json({ error: 'Insufficient permissions' }, 403);
    }

    c.set('orgId', orgId);
    c.set('orgRole', membership.type);
    c.set('orgAccessAll', membership.accessAll === 1);
    c.set('orgMembership', membership);
    await next();
  };
}

export function orgBodyMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const body = await c.req.json();
    c.set('requestBody', body);
    if (body.organizationId == null) return next();
    if (typeof body.organizationId !== 'string' || body.organizationId.length === 0) {
      return c.json({ error: 'Organization ID required' }, 400);
    }
    return orgMemberMiddleware([0, 1, 2, 3, 4], body.organizationId)(c, next);
  };
}

/**
 * Owner role middleware (type = 0 = Owner)
 */
export function ownerMiddleware() {
  return orgMemberMiddleware([0]);
}

/**
 * Admin+ middleware (type 0 = Owner, 1 = Admin)
 */
export function adminOrgMiddleware() {
  return orgMemberMiddleware([0, 1]);
}

/**
 * Manager+ middleware (type 0 = Owner, 1 = Admin, 3 = legacy Manager)
 */
export function managerMiddleware() {
  return orgMemberMiddleware([0, 1, 3]);
}

export function collectionManagerMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    if (c.get('orgRole') === 3 && !c.get('orgAccessAll')) {
      return c.json({ error: 'Insufficient permissions' }, 403);
    }
    await next();
  };
}

/**
 * Verify that a collection belongs to the organization in the authorized path.
 */
export function orgCollectionMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const orgId = c.get('orgId')!;
    const collectionId = c.req.param('collId');
    if (!collectionId) {
      return c.json({ error: 'Collection ID required' }, 400);
    }
    const collection = await getDb(c.env).select().from(collections).where(and(
      eq(collections.id, collectionId),
      eq(collections.orgId, orgId)
    )).get();

    if (!collection) {
      return c.json({ error: 'Collection not found' }, 404);
    }

    await next();
  };
}

export async function canAccessCollections(
  env: Env,
  userId: string,
  orgId: string,
  collectionIds: string[],
  write: boolean
): Promise<boolean> {
  if (typeof orgId !== 'string' || orgId.length === 0) return false;
  const membership = await getConfirmedMembership(env, userId, orgId);
  if (!membership) return false;

  const db = getDb(env);
  const uniqueIds = [...new Set(collectionIds)];
  if (uniqueIds.length === 0) {
    return membership.accessAll === 1 || membership.type === 0 || membership.type === 1;
  }

  const orgCollections = await db.select({ id: collections.id }).from(collections).where(and(
    eq(collections.orgId, orgId),
    inArray(collections.id, uniqueIds)
  )).all();
  if (orgCollections.length !== uniqueIds.length) return false;

  if (membership.accessAll === 1 || membership.type === 0 || membership.type === 1) return true;

  // No direct user-collection assignment table exists in this schema; group and
  // cipher links are checked only after validating the collections belong to this org.
  const groupCollections = await db.select({ collectionId: collectionsGroups.collectionId })
    .from(collectionsGroups)
    .innerJoin(groups, eq(groups.id, collectionsGroups.groupId))
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, collectionsGroups.groupId))
    .where(and(
      eq(groups.orgId, orgId),
      eq(groupsUsers.userId, userId),
      inArray(collectionsGroups.collectionId, uniqueIds),
      ...(write ? [eq(collectionsGroups.readOnly, 0)] : [])
    )).all();
  const groupCollectionIds = new Set(groupCollections.map((row) => row.collectionId));
  if (groupCollectionIds.size === uniqueIds.length) return true;

  const cipherCollections = await db.select({ collectionId: ciphersCollections.collectionId })
    .from(ciphersCollections)
    .innerJoin(ciphers, eq(ciphers.id, ciphersCollections.cipherId))
    .where(and(
      eq(ciphers.userId, userId),
      eq(ciphers.organizationId, orgId),
      inArray(ciphersCollections.collectionId, uniqueIds)
    )).all();

  const cipherCollectionIds = new Set(cipherCollections.map((row) => row.collectionId));
  return cipherCollectionIds.size === uniqueIds.length;
}

/**
 * Whether a member may reach an item of an organization.
 *
 * The rule is the one sync applies to decide which items to list: an item the
 * user reaches through one of its collections, directly or through a group, or
 * because the membership or a group covers the whole organization. Both go
 * through `canReachCipherWithAccess`, so the items sync shows and the items
 * these routes open are the same set.
 */
export async function canReachCipher(
  env: Env,
  userId: string,
  cipher: typeof ciphers.$inferSelect,
): Promise<boolean> {
  const db = getDb(env);
  const access = await loadUserAccess(db, userId);
  const collectionIds = await cipherCollectionIds(db, cipher.id);
  return canReachCipherWithAccess(cipher, collectionIds, userId, access);
}

/** The collections an item is in. */
export async function cipherCollectionIds(db: ReturnType<typeof getDb>, cipherId: string): Promise<string[]> {
  const rows = await db.select({ collectionId: ciphersCollections.collectionId })
    .from(ciphersCollections)
    .where(eq(ciphersCollections.cipherId, cipherId))
    .all();
  return rows.map((row) => row.collectionId);
}

/** The static segments of the cipher router, which the `/:id` routes must not read as an id. */
const STATIC_CIPHER_ROUTES = new Set([
  'move', 'delete', 'restore', 'restore-admin', 'archive', 'unarchive',
  'delete-admin', 'bulk-shared-folders', 'bulk-collections', 'create', 'admin',
  'organization-details', 'import', 'purge',
]);

/**
 * Resolve a cipher and authorize it against its stored organization, never a client-supplied one.
 *
 * `pathParam` defaults to `id`. The router registers its static routes before
 * `/:id` (Hono matches in registration order), but the middleware also refuses
 * the known static names, so a later-added route cannot silently resolve to
 * the wrong handler if it is registered after `/:id`.
 */
export function cipherAccessMiddleware(pathParam = 'id') {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const userId = c.get('userId');
    const cipherId = c.req.param(pathParam);
    if (!cipherId) {
      return c.json({ error: 'Cipher ID required' }, 400);
    }
    if (STATIC_CIPHER_ROUTES.has(cipherId)) {
      return c.json({ error: 'Cipher not found' }, 404);
    }
    const cipher = await getDb(c.env).select().from(ciphers)
      .where(eq(ciphers.id, cipherId)).get();

    if (!cipher) {
      return c.json({ error: 'Cipher not found' }, 404);
    }

    if (cipher.organizationId) {
      const membership = await getConfirmedMembership(c.env, userId, cipher.organizationId);
      if (!membership) {
        return c.json({ error: 'Cipher not found' }, 404);
      }
      c.set('orgId', cipher.organizationId);
      c.set('orgRole', membership.type);
    }

    // An item of an organization is reachable when the member may see it at
    // all, which is what the access restrictions decide: a member who has
    // access to one of the collections the item is in may read it, even
    // though they may not change it.
    const allowed = cipher.organizationId
      ? await canReachCipher(c.env, userId, cipher)
      : cipher.userId === userId;

    if (!allowed) {
      return c.json({ error: 'Cipher not found' }, 404);
    }

    c.set('cipher', cipher);
    await next();
  };
}

export function parseCollectionIds(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((id): id is string => typeof id === 'string');
  }
  if (typeof value !== 'string' || !value) return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === 'string') : [];
  } catch {
    return [];
  }
}

/**
 * Whether a membership may edit every collection of its organization and the
 * items in them (upstream's `can_edit_any_collection`, organization.rs:1160).
 *
 * Upstream also grants it to a Custom member with the "Edit any collection"
 * permission; cf_src has no custom-permissions column, so only the
 * organization-wide access of an Owner, Admin or access-all member counts.
 */
export function canEditAnyCollection(membership: { type: number; accessAll: number | boolean | null }): boolean {
  return membership.accessAll === 1 || membership.accessAll === true
    || membership.type === 0 || membership.type === 1;
}

/**
 * Secure middleware - requires master password verification for sensitive actions
 */
export function secureMiddleware() {
  return async (c: Context<{ Bindings: Env; Variables: Variables }, string>, next: Next) => {
    const masterPasswordHash = c.req.header('X-MasterPassword-Hash');
    if (!masterPasswordHash) {
      return c.json({ error: 'Master password verification required' }, 400);
    }

    // The master password hash is sent by the client for sensitive operations
    // Store it for downstream handlers to verify
    c.set('masterPasswordHash', masterPasswordHash);
    await next();
  };
}
