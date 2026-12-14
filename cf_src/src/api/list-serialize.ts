import { and, eq, inArray } from 'drizzle-orm';
import type { Database } from '../db';
import { folders, orgPolicies, sends, usersOrganizations } from '../db/schema';
import { MEMBERSHIP_STATUS_ACCEPTED, MEMBERSHIP_STATUS_CONFIRMED } from '../db/membership';
import { formatDate } from './cipher-serialize';

/**
 * Serializing folders, policies and sends the way the Bitwarden API returns
 * them.
 *
 * Upstream builds these in `Folder::to_json` (src/db/models/folder.rs:52),
 * `OrgPolicy::to_json` (src/db/models/org_policy.rs:104) and
 * `Send::to_json` (src/db/models/send.rs:162). The folder and policy lists,
 * the send list, and sync all use these functions, so the same object comes
 * back whichever route the client asks.
 */

/** One folder (src/db/models/folder.rs:52). */
export function serializeFolder(folder: typeof folders.$inferSelect): Record<string, unknown> {
  return {
    id: folder.id,
    revisionDate: formatDate(folder.updatedAt),
    name: folder.name,
    object: 'folder',
  };
}

/**
 * One organization policy (src/db/models/org_policy.rs:104).
 *
 * A policy with an unreadable data column is returned with `data: null`, as
 * upstream's `unwrap_or(Value::Null)` does. The Single Org policy (type 8)
 * carries an extra `canToggleState` the clients expect.
 */
export function serializePolicy(policy: typeof orgPolicies.$inferSelect): Record<string, unknown> {
  let data: unknown = null;
  if (policy.data) {
    try {
      data = JSON.parse(policy.data);
    } catch {
      data = null;
    }
  }

  const result: Record<string, unknown> = {
    id: policy.uuid,
    organizationId: policy.orgId,
    type: policy.atype,
    data,
    enabled: policy.enabled === 1,
    revisionDate: formatDate(policy.updatedAt),
    object: 'policy',
  };

  // Upstream adds this so the clients may toggle the Single Org policy on an
  // organization with claimed domains.
  if (policy.atype === 8) {
    result['canToggleState'] = true;
  }

  return result;
}

/** Base64url, without padding, of a byte string. */
function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The 16 bytes of a UUID, as upstream's `Uuid::parse_str` reads them. */
function uuidBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, '');
  const bytes = new Uint8Array(16);
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return bytes;
  for (let i = 0; i < 16; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * Parse and lower-case the first letter of every JSON key, recursively, the
 * way upstream's `LowerCase` deserializer does (src/util.rs:684). The `ssn`
 * key is special-cased to all lower case.
 */
function lowerCaseFirstKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => lowerCaseFirstKeys(item));
  }
  if (typeof value === 'object' && value !== null) {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      const lowered = key.toLowerCase() === 'ssn'
        ? 'ssn'
        : key.charAt(0).toLowerCase() + key.slice(1);
      result[lowered] = lowerCaseFirstKeys(item);
    }
    return result;
  }
  return value;
}

/** A send's data blob, with the first letter of each key lower-cased. */
function sendData(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return lowerCaseFirstKeys(JSON.parse(raw));
  } catch {
    return null;
  }
}

/**
 * One send (src/db/models/send.rs:162).
 *
 * The content is stored in `data`; it is served as `text` for a text send and
 * as `file` for a file send. The mobile clients expect a file's size to be a
 * string, so a numeric size is converted.
 *
 * cf_src stores neither an authentication type nor a password hash for sends
 * and never asks for a password when one is opened, so `authType` is "no
 * auth" (2), `password` is null, and `disabled`/`emails` have no column to
 * read; upstream fills those in from columns this port does not have.
 */
export function serializeSend(send: typeof sends.$inferSelect): Record<string, unknown> {
  const data = sendData(send.data);
  if (typeof data === 'object' && data !== null && !Array.isArray(data)) {
    const record = data as Record<string, unknown>;
    if (typeof record['size'] === 'number') {
      record['size'] = String(record['size']);
    }
  }

  return {
    id: send.uuid,
    accessId: base64url(uuidBytes(send.uuid)),
    type: send.type,

    name: send.name,
    notes: send.notes,
    text: send.type === 0 ? data : null,
    file: send.type === 1 ? data : null,

    key: send.key,
    maxAccessCount: send.maxAccessCount,
    accessCount: send.accessCount ?? 0,
    password: null,
    authType: 2,
    disabled: false,
    hideEmail: send.hideEmail === 1,
    emails: null,

    revisionDate: formatDate(send.revisionDate),
    expirationDate: formatDate(send.expirationDate),
    deletionDate: formatDate(send.deletionDate),
    object: 'send',
  };
}

/** The user's folders, in the order the database returns them. */
export async function findFolders(db: Database, userId: string): Promise<Array<typeof folders.$inferSelect>> {
  return db.select().from(folders).where(eq(folders.userId, userId)).all();
}

/** The user's sends, as upstream's `Send::find_by_user` returns them. */
export async function findSends(db: Database, userId: string): Promise<Array<typeof sends.$inferSelect>> {
  return db.select().from(sends).where(eq(sends.userId, userId)).all();
}

/**
 * The policies of the organizations the user has a membership in the given
 * statuses with, as upstream's `find_confirmed_by_user` and
 * `find_accepted_and_confirmed_by_user` collect them.
 */
export async function findPolicies(
  db: Database,
  userId: string,
  confirmedOnly: boolean,
): Promise<Array<typeof orgPolicies.$inferSelect>> {
  const memberships = await db.select({ organizationId: usersOrganizations.organizationId })
    .from(usersOrganizations)
    .where(and(
      eq(usersOrganizations.userId, userId),
      confirmedOnly
        ? eq(usersOrganizations.status, MEMBERSHIP_STATUS_CONFIRMED)
        : inArray(usersOrganizations.status, [MEMBERSHIP_STATUS_ACCEPTED, MEMBERSHIP_STATUS_CONFIRMED]),
    ))
    .all();
  const orgIds = memberships.map((row) => row.organizationId);
  if (orgIds.length === 0) return [];

  return db.select().from(orgPolicies)
    .where(inArray(orgPolicies.orgId, orgIds))
    .all();
}
