/**
 * Who can reach which vault item and collection.
 *
 * Upstream decides item visibility in `Cipher::find_by_user`
 * (src/db/models/cipher.rs:1025) and item permissions in
 * `get_access_restrictions` (src/db/models/cipher.rs:778). Both depend on the
 * same facts: the user's memberships, the collections they were given
 * directly, the collections their groups carry, and the groups that grant the
 * whole organization. That data is loaded once per request, so the cost does
 * not grow with the number of items.
 *
 * The single-item routes (through `buildCipherContext`) and sync both go
 * through here, so an item that sync lists is exactly an item those routes let
 * the user open.
 */
import { and, eq, inArray, or } from 'drizzle-orm';
import type { Database } from '../db';
import {
  ciphers,
  ciphersCollections,
  collections,
  collectionsGroups,
  groups,
  groupsUsers,
  organizations,
  usersCollections,
  usersOrganizations,
} from '../db/schema';
import {
  MEMBERSHIP_STATUS_CONFIRMED,
  MEMBERSHIP_TYPE_ADMIN,
  MEMBERSHIP_TYPE_MANAGER,
  MEMBERSHIP_TYPE_OWNER,
} from '../db/membership';

/** What one membership lets its user do in one organization's collections. */
export interface MembershipAccess {
  /** The membership row's id, which the clients see as organizationUserId. */
  id: string;
  organizationId: string;
  type: number;
  status: number;
  accessAll: boolean;
  enabled: boolean;
  /** Whether the organization itself is enabled. */
  organizationEnabled: boolean;
  /** The organization key wrapped for this member, null until they accept. */
  key: string | null;
}

/** The read-only, hide-passwords and manage flags of one collection grant. */
export interface CollectionFlags {
  readOnly: boolean;
  hidePasswords: boolean;
  manage: boolean;
}

/** Everything the user's memberships and groups say about vault access. */
export interface UserAccess {
  /** The user's memberships, by organization id. */
  memberships: Map<string, MembershipAccess>;
  /** The collections the user was given directly, with their flags. */
  directCollections: Map<string, CollectionFlags>;
  /**
   * The collections the user's groups reach, with the flags of all those
   * groups combined: the most permissive value wins for each flag, as
   * upstream combines them (src/db/models/collection.rs:1134).
   */
  groupCollections: Map<string, CollectionFlags>;
  /** The organizations in which one of the user's groups reaches every item. */
  groupFullAccessOrgs: Set<string>;
}

/** Whether the member has organization-wide item access. */
function hasFullAccess(membership: MembershipAccess): boolean {
  return membership.accessAll
    || membership.type === MEMBERSHIP_TYPE_OWNER
    || membership.type === MEMBERSHIP_TYPE_ADMIN;
}

/**
 * Whether the member ranks at least as high as the legacy Manager. Upstream
 * compares by role authority, where a Manager sits above a Custom member
 * (src/db/models/organization.rs:177).
 */
function isManagerOrHigher(type: number): boolean {
  return type === MEMBERSHIP_TYPE_OWNER
    || type === MEMBERSHIP_TYPE_ADMIN
    || type === MEMBERSHIP_TYPE_MANAGER;
}

/**
 * Load the user's memberships and collection grants.
 *
 * A collection can be reached directly, through a group, or because the
 * membership or one of the groups grants the whole organization. The rows
 * behind these maps come from four queries, whatever the amount of data.
 */
export async function loadUserAccess(db: Database, userId: string): Promise<UserAccess> {
  const access: UserAccess = {
    memberships: new Map(),
    directCollections: new Map(),
    groupCollections: new Map(),
    groupFullAccessOrgs: new Set(),
  };

  const membershipRows = await db.select({
    id: usersOrganizations.id,
    organizationId: usersOrganizations.organizationId,
    type: usersOrganizations.type,
    status: usersOrganizations.status,
    accessAll: usersOrganizations.accessAll,
    enabled: usersOrganizations.enabled,
    key: usersOrganizations.key,
    organizationEnabled: organizations.enabled,
  })
    .from(usersOrganizations)
    .innerJoin(organizations, eq(organizations.id, usersOrganizations.organizationId))
    .where(eq(usersOrganizations.userId, userId))
    .all();
  for (const row of membershipRows) {
    access.memberships.set(row.organizationId, {
      id: row.id,
      organizationId: row.organizationId,
      type: row.type,
      status: row.status,
      accessAll: row.accessAll === 1,
      enabled: row.enabled === 1,
      organizationEnabled: row.organizationEnabled === 1,
      key: row.key,
    });
  }

  const directRows = await db.select({
    collectionId: usersCollections.collectionId,
    readOnly: usersCollections.readOnly,
    hidePasswords: usersCollections.hidePasswords,
    manage: usersCollections.manage,
  })
    .from(usersCollections)
    .where(eq(usersCollections.userId, userId))
    .all();
  for (const row of directRows) {
    access.directCollections.set(row.collectionId, {
      readOnly: row.readOnly === 1,
      hidePasswords: row.hidePasswords === 1,
      manage: row.manage === 1,
    });
  }

  // The groups the user is in, and the collections those groups reach. A
  // group only matters for the organization it belongs to.
  const groupRows = await db.select({
    collectionId: collectionsGroups.collectionId,
    readOnly: collectionsGroups.readOnly,
    hidePasswords: collectionsGroups.hidePasswords,
    manage: collectionsGroups.manage,
  })
    .from(collectionsGroups)
    .innerJoin(collections, eq(collections.id, collectionsGroups.collectionId))
    .innerJoin(groups, and(eq(groups.id, collectionsGroups.groupId), eq(groups.orgId, collections.orgId)))
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, collectionsGroups.groupId))
    .where(eq(groupsUsers.userId, userId))
    .all();
  for (const row of groupRows) {
    const existing = access.groupCollections.get(row.collectionId);
    // The most permissive value of each flag wins across the user's groups.
    access.groupCollections.set(row.collectionId, {
      readOnly: (existing?.readOnly ?? true) && row.readOnly === 1,
      hidePasswords: (existing?.hidePasswords ?? true) && row.hidePasswords === 1,
      manage: (existing?.manage ?? false) || row.manage === 1,
    });
  }

  // A group that reaches a whole organization does so even for collections it
  // is not assigned to.
  const fullGroups = await db.select({ organizationId: groups.orgId })
    .from(groups)
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, groups.id))
    .innerJoin(organizations, eq(organizations.id, groups.orgId))
    .where(and(
      eq(groupsUsers.userId, userId),
      eq(groups.accessAll, 1),
      eq(organizations.enabled, 1),
    ))
    .all();
  for (const row of fullGroups) {
    access.groupFullAccessOrgs.add(row.organizationId);
  }

  return access;
}

/**
 * Whether one of the user's confirmed, enabled memberships covers the
 * organization, and that organization is enabled.
 */
export function activeMembership(access: UserAccess, organizationId: string): MembershipAccess | null {
  const membership = access.memberships.get(organizationId);
  if (!membership) return null;
  if (membership.status !== MEMBERSHIP_STATUS_CONFIRMED) return null;
  if (!membership.enabled || !membership.organizationEnabled) return null;
  return membership;
}

/** What one user may do with one item. */
export interface CipherPermissions {
  /** Whether the user may change the item. */
  edit: boolean;
  /** Whether the user may see the passwords. */
  viewPassword: boolean;
  /** Whether the user may change who the item is shared with. */
  manage: boolean;
}

/**
 * Whether the user can reach an item at all.
 *
 * Upstream's `find_by_user` (visible items) and `get_access_restrictions`
 * (single items) both allow: the owner, a member with organization-wide
 * access, a member a full-access group covers, and a member who reaches one of
 * the item's collections directly or through a group.
 */
export function canReachCipherWithAccess(
  cipher: typeof ciphers.$inferSelect,
  collectionIds: string[],
  userId: string,
  access: UserAccess,
): boolean {
  if (!cipher.organizationId) {
    return cipher.userId === userId;
  }

  const membership = activeMembership(access, cipher.organizationId);
  if (!membership) return false;

  if (hasFullAccess(membership) || access.groupFullAccessOrgs.has(cipher.organizationId)) {
    return true;
  }

  return collectionIds.some((collectionId) =>
    access.directCollections.has(collectionId) || access.groupCollections.has(collectionId)
  );
}

/**
 * What the user may do with one item.
 *
 * Upstream's `get_access_restrictions` (src/db/models/cipher.rs:778): a
 * personal item can always be changed, and an organization's item depends on
 * the member's role and on the collections it is in. A flag that is set on
 * every collection the item is in applies to the whole item, so a member who
 * may only read one of its collections may only read the item.
 */
export function cipherPermissions(
  cipher: typeof ciphers.$inferSelect,
  collectionIds: string[],
  userId: string,
  access: UserAccess,
): CipherPermissions {
  if (!cipher.organizationId) {
    const isOwner = cipher.userId === userId;
    return { edit: isOwner, viewPassword: isOwner, manage: isOwner };
  }

  const membership = access.memberships.get(cipher.organizationId);
  if (!membership || membership.status !== MEMBERSHIP_STATUS_CONFIRMED) {
    return { edit: false, viewPassword: false, manage: false };
  }

  // An owner or admin, a member with access to everything, or a member a
  // full-access group covers may do as they like with the organization's items.
  const full = hasFullAccess(membership) || access.groupFullAccessOrgs.has(cipher.organizationId);

  if (collectionIds.length === 0) {
    return { edit: full, viewPassword: full, manage: full };
  }

  // A member's own access to a collection takes precedence over the access
  // their groups give them.
  let readOnly = true;
  let hidePasswords = true;
  let manage = false;
  for (const collectionId of collectionIds) {
    const flags = access.directCollections.get(collectionId) ?? access.groupCollections.get(collectionId);
    if (!flags) {
      // A collection the member has no access to at all.
      readOnly = true;
      hidePasswords = true;
      continue;
    }
    readOnly = readOnly && flags.readOnly;
    hidePasswords = hidePasswords && flags.hidePasswords;
    manage = manage || flags.manage;
  }

  if (full) {
    return { edit: true, viewPassword: true, manage: true };
  }

  return { edit: !readOnly, viewPassword: !hidePasswords, manage };
}

/**
 * The read-only, hide-passwords and manage flags a collection carries for the
 * user, as upstream's `Collection::to_json_details` computes them
 * (src/db/models/collection.rs:131).
 */
export function collectionFlags(
  organizationId: string,
  collectionId: string,
  access: UserAccess,
): CollectionFlags {
  const membership = access.memberships.get(organizationId);
  if (!membership || membership.status !== MEMBERSHIP_STATUS_CONFIRMED) {
    return { readOnly: true, hidePasswords: true, manage: false };
  }

  if (hasFullAccess(membership)) {
    return {
      readOnly: false,
      hidePasswords: false,
      manage: isManagerOrHigher(membership.type),
    };
  }

  // Only a Manager manages a collection, and only with read and write access
  // to it unless the manage flag says otherwise.
  const isManager = membership.type === MEMBERSHIP_TYPE_MANAGER;
  const direct = access.directCollections.get(collectionId);
  if (direct) {
    return {
      readOnly: direct.readOnly,
      hidePasswords: direct.hidePasswords,
      manage: isManager && (direct.manage || (!direct.readOnly && !direct.hidePasswords)),
    };
  }
  const viaGroup = access.groupCollections.get(collectionId);
  if (viaGroup) {
    return {
      readOnly: viaGroup.readOnly,
      hidePasswords: viaGroup.hidePasswords,
      manage: isManager && (viaGroup.manage || (!viaGroup.readOnly && !viaGroup.hidePasswords)),
    };
  }

  return { readOnly: false, hidePasswords: false, manage: false };
}

/**
 * The items the user can see in their own vault.
 *
 * Upstream's `Cipher::find_by_user` with `visible_only` (cipher.rs:1025): the
 * user's own items, and the organization's items that a collection, a group,
 * or organization-wide access reaches. Upstream deliberately leaves out the
 * items of an owner or admin who restricted themselves to selected
 * collections; they remain reachable through the organization vault.
 *
 * Trashed items are included, with their deleted date, so the clients can show
 * the trash.
 */
export async function findVisibleCiphers(
  db: Database,
  userId: string,
): Promise<Array<typeof ciphers.$inferSelect>> {
  // The items in a collection the user was given directly.
  const directCipherIds = db.select({ id: ciphersCollections.cipherId })
    .from(ciphersCollections)
    .innerJoin(usersCollections, and(
      eq(usersCollections.collectionId, ciphersCollections.collectionId),
      eq(usersCollections.userId, userId),
    ));

  // The items in a collection one of the user's groups reaches. The group has
  // to belong to the same organization as the collection.
  const groupCipherIds = db.select({ id: ciphersCollections.cipherId })
    .from(ciphersCollections)
    .innerJoin(collections, eq(collections.id, ciphersCollections.collectionId))
    .innerJoin(collectionsGroups, eq(collectionsGroups.collectionId, ciphersCollections.collectionId))
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, collectionsGroups.groupId))
    .innerJoin(groups, and(eq(groups.id, groupsUsers.groupId), eq(groups.orgId, collections.orgId)))
    .where(eq(groupsUsers.userId, userId));

  // The organizations where one of the user's groups reaches every item.
  const fullAccessGroupOrgs = db.select({ organizationId: groups.orgId })
    .from(groups)
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, groups.id))
    .where(and(eq(groupsUsers.userId, userId), eq(groups.accessAll, 1)));

  const rows = await db.select({ cipher: ciphers })
    .from(ciphers)
    .leftJoin(usersOrganizations, and(
      eq(usersOrganizations.organizationId, ciphers.organizationId),
      eq(usersOrganizations.userId, userId),
    ))
    .leftJoin(organizations, eq(organizations.id, ciphers.organizationId))
    .where(or(
      // An item the user owns.
      eq(ciphers.userId, userId),
      and(
        eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
        eq(usersOrganizations.enabled, 1),
        eq(organizations.enabled, 1),
        or(
          // Access to the whole organization.
          eq(usersOrganizations.accessAll, 1),
          inArray(ciphers.organizationId, fullAccessGroupOrgs),
          inArray(ciphers.id, directCipherIds),
          inArray(ciphers.id, groupCipherIds),
        ),
      ),
    ))
    .all();

  return rows.map((row) => row.cipher);
}

/**
 * The organization collections the user can see, as upstream's
 * `Collection::find_by_user_uuid` (src/db/models/collection.rs:291) selects
 * them: directly assigned, through a group, or because their membership or a
 * group reaches the whole organization.
 */
export async function findVisibleCollections(
  db: Database,
  userId: string,
): Promise<Array<typeof collections.$inferSelect>> {
  // The collections the user was given directly.
  const directCollectionIds = db.select({ id: usersCollections.collectionId })
    .from(usersCollections)
    .where(eq(usersCollections.userId, userId));

  // The collections one of the user's groups reaches.
  const groupCollectionIds = db.select({ id: collectionsGroups.collectionId })
    .from(collectionsGroups)
    .innerJoin(collections, eq(collections.id, collectionsGroups.collectionId))
    .innerJoin(groups, and(eq(groups.id, collectionsGroups.groupId), eq(groups.orgId, collections.orgId)))
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, collectionsGroups.groupId))
    .where(eq(groupsUsers.userId, userId));

  // The organizations where one of the user's groups reaches every collection.
  const fullAccessGroupOrgs = db.select({ organizationId: groups.orgId })
    .from(groups)
    .innerJoin(groupsUsers, eq(groupsUsers.groupId, groups.id))
    .where(and(eq(groupsUsers.userId, userId), eq(groups.accessAll, 1)));

  const rows = await db.select({ collection: collections })
    .from(collections)
    .innerJoin(usersOrganizations, and(
      eq(usersOrganizations.organizationId, collections.orgId),
      eq(usersOrganizations.userId, userId),
    ))
    .innerJoin(organizations, eq(organizations.id, collections.orgId))
    .where(and(
      eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED),
      eq(usersOrganizations.enabled, 1),
      eq(organizations.enabled, 1),
      or(
        eq(usersOrganizations.accessAll, 1),
        inArray(collections.orgId, fullAccessGroupOrgs),
        inArray(collections.id, directCollectionIds),
        inArray(collections.id, groupCollectionIds),
      ),
    ))
    .all();

  return rows.map((row) => row.collection);
}

/** The collections each of the given items is in. */
export async function collectionsByCipher(
  db: Database,
  cipherIds: string[],
): Promise<Map<string, string[]>> {
  const result = new Map<string, string[]>();
  if (cipherIds.length === 0) return result;

  const rows = await db.select({
    cipherId: ciphersCollections.cipherId,
    collectionId: ciphersCollections.collectionId,
  })
    .from(ciphersCollections)
    .where(inArray(ciphersCollections.cipherId, cipherIds))
    .all();
  for (const row of rows) {
    const existing = result.get(row.cipherId);
    if (existing) {
      existing.push(row.collectionId);
    } else {
      result.set(row.cipherId, [row.collectionId]);
    }
  }
  return result;
}
