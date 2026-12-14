/**
 * Serializing vault items the way the Bitwarden API expects them.
 *
 * Upstream (src/db/models/cipher.rs:254) answers with an object of type
 * "cipherDetails", whose fields are all camelCase. The content of every kind
 * of item lives in one `data` column, and the eight type fields in the
 * response are filled in from it: the one matching the item's type, and null
 * for the other seven.
 *
 * The fields that depend on who is asking — the folder, whether the item is a
 * favorite, whether it is archived, and what the user may do with it — are
 * looked up for the whole batch at once, so a list of items costs the same
 * number of queries however many items it holds.
 */
import { and, eq, inArray } from 'drizzle-orm';
import type { Database } from '../db';
import {
  archives,
  attachments as attachmentRows,
  ciphers,
  favorites,
  folders,
  foldersCiphers,
} from '../db/schema';
import {
  CipherPermissions,
  UserAccess,
  cipherPermissions,
  collectionsByCipher,
  loadUserAccess,
} from './cipher-access';

export type { CipherPermissions } from './cipher-access';

/** The type of an item, and the field its content is returned in. */
export const CIPHER_TYPES = {
  login: 1,
  secureNote: 2,
  card: 3,
  identity: 4,
  sshKey: 5,
  bankAccount: 6,
  driversLicense: 7,
  passport: 8,
} as const;

/** The field each type's content goes in. */
const TYPE_FIELD: Record<number, string> = {
  1: 'login',
  2: 'secureNote',
  3: 'card',
  4: 'identity',
  5: 'sshKey',
  6: 'bankAccount',
  7: 'driversLicense',
  8: 'passport',
};

/** The eight type fields, in the order upstream lists them. */
const TYPE_FIELDS = [
  'login', 'secureNote', 'card', 'identity',
  'sshKey', 'bankAccount', 'driversLicense', 'passport',
] as const;

/** The date the upstream fallback uses when a date cannot be read. */
const EPOCH_DATE = '1970-01-01T00:00:00.000000Z';

/**
 * A UNIX timestamp as the Bitwarden API writes dates: RFC 3339 with
 * microseconds and a `Z` (upstream's `format_date`, src/util.rs:520).
 */
export function formatDate(unixSeconds: number | null | undefined): string | null {
  if (unixSeconds === null || unixSeconds === undefined) return null;
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) return null;
  // The API writes six digits of a second, so the milliseconds are padded out.
  return date.toISOString().replace(/\.(\d{3})Z$/, '.$1000Z');
}

/**
 * A date read from a request, normalized the way the API writes it.
 *
 * A date that cannot be read becomes the epoch, as upstream's
 * `validate_and_format_date` does (src/util.rs:526).
 */
export function validateAndFormatDate(value: string | null | undefined): string {
  if (!value) return EPOCH_DATE;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return EPOCH_DATE;
  return formatDate(Math.floor(parsed / 1000)) ?? EPOCH_DATE;
}

/**
 * Whether the content of an item is a sealed blob rather than a type's
 * fields.
 *
 * Upstream recognizes it by a `format_version` key (src/db/models/cipher.rs:75),
 * which is how a v2 account's item is stored.
 */
export function isBlobValue(data: unknown): boolean {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return false;
  return 'format_version' in data;
}

/** A parsed JSON value, or null when it cannot be read. */
function parseJson(raw: string | null | undefined): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/**
 * The custom fields of an item, as upstream returns them.
 *
 * A field's type has to be a number; a string is converted, and anything
 * that cannot be converted becomes the hidden type 1, so a broken value
 * cannot leak what it was (upstream's `to_json_scoped`, cipher.rs:304).
 */
export function serializeFields(raw: string | null | undefined): unknown[] | null {
  if (raw === null || raw === undefined) return null;

  const parsed = parseJson(raw);
  if (!Array.isArray(parsed)) return [];

  return parsed.map((field) => {
    if (typeof field !== 'object' || field === null || Array.isArray(field)) {
      return field;
    }

    const item = field as Record<string, unknown>;
    const type = item['type'];

    if (typeof type === 'number') {
      return item;
    }

    if (typeof type === 'string') {
      const parsedType = Number.parseInt(type, 10);
      return { ...item, type: Number.isNaN(parsedType) ? 1 : parsedType };
    }

    return { ...item, type: 1 };
  });
}

/**
 * The password history of an item, as upstream returns it.
 *
 * An entry without a password is dropped, because the newer clients choke on
 * it, and a missing or unreadable date becomes the epoch
 * (cipher.rs:334).
 */
export function serializePasswordHistory(raw: string | null | undefined): unknown[] | null {
  if (raw === null || raw === undefined) return null;

  const parsed = parseJson(raw);
  if (!Array.isArray(parsed)) return [];

  return parsed
    .filter((entry) => {
      if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return false;
      return typeof (entry as Record<string, unknown>)['password'] === 'string';
    })
    .map((entry) => {
      const item = entry as Record<string, unknown>;
      const lastUsed = item['lastUsedDate'];
      return {
        ...item,
        lastUsedDate: typeof lastUsed === 'string' ? validateAndFormatDate(lastUsed) : EPOCH_DATE,
      };
    });
}

/** The per-user facts about a set of items. */
export interface CipherContext {
  /** The folder each item is in, for the items that are in one. */
  folders: Map<string, string>;
  /** The items the user has marked as favorites. */
  favorites: Set<string>;
  /** When each item was archived, for the items that are. */
  archived: Map<string, number>;
  /** The collections each item is in. */
  collections: Map<string, string[]>;
  /** What the user may do with each item. */
  permissions: Map<string, CipherPermissions>;
  /** The attachment rows of each item (upstream's `cipher_attachments`). */
  attachments: Map<string, Array<typeof attachmentRows.$inferSelect>>;
}

/**
 * Look up everything a response needs about a set of items, in one go.
 *
 * The facts that depend on the user's organization access (which collections
 * an item is in, and what the user may do with it) come from the shared access
 * module, so a batch of items costs the same number of queries as a single
 * one, and the rules are the same as sync's.
 */
export async function buildCipherContext(
  db: Database,
  userId: string,
  cipherRows: Array<typeof ciphers.$inferSelect>,
): Promise<CipherContext> {
  const context: CipherContext = {
    folders: new Map(),
    favorites: new Set(),
    archived: new Map(),
    collections: new Map(),
    permissions: new Map(),
    attachments: new Map(),
  };

  const cipherIds = cipherRows.map((cipher) => cipher.id);
  if (cipherIds.length === 0) return context;

  const access = await loadUserAccess(db, userId);
  await addCipherContext(db, userId, cipherRows, context, access);
  return context;
}

/**
 * Fill in the user-specific part of a context for a set of items, given
 * access data that has already been loaded.
 */
export async function addCipherContext(
  db: Database,
  userId: string,
  cipherRows: Array<typeof ciphers.$inferSelect>,
  context: CipherContext,
  access: UserAccess,
): Promise<void> {
  const cipherIds = cipherRows.map((cipher) => cipher.id);
  if (cipherIds.length === 0) return;

  // The folder each item is in.
  const folderRows = await db.select({ cipherId: foldersCiphers.cipherId, folderId: foldersCiphers.folderId })
    .from(foldersCiphers)
    .innerJoin(folders, eq(folders.id, foldersCiphers.folderId))
    .where(and(inArray(foldersCiphers.cipherId, cipherIds), eq(folders.userId, userId)))
    .all();
  for (const row of folderRows) {
    context.folders.set(row.cipherId, row.folderId);
  }

  // The items the user has marked as favorites.
  const favoriteRows = await db.select({ cipherId: favorites.cipherId })
    .from(favorites)
    .where(and(inArray(favorites.cipherId, cipherIds), eq(favorites.userId, userId)))
    .all();
  for (const row of favoriteRows) {
    context.favorites.add(row.cipherId);
  }

  // The items the user has put away.
  const archiveRows = await db.select({ cipherId: archives.cipherId, archivedAt: archives.archivedAt })
    .from(archives)
    .where(and(inArray(archives.cipherId, cipherIds), eq(archives.userId, userId)))
    .all();
  for (const row of archiveRows) {
    context.archived.set(row.cipherId, row.archivedAt ?? 0);
  }

  // The collections each item is in, and what the user may do with it.
  const cipherCollections = await collectionsByCipher(db, cipherIds);
  for (const cipher of cipherRows) {
    const collectionIds = cipherCollections.get(cipher.id) ?? [];
    context.collections.set(cipher.id, collectionIds);
    context.permissions.set(cipher.id, cipherPermissions(cipher, collectionIds, userId, access));
  }

  // The attachment rows of each item. Upstream batches them the same way
  // (`CipherSyncData`, src/db/models/cipher.rs:286).
  const attachmentData = await db.select().from(attachmentRows)
    .where(inArray(attachmentRows.cipherId, cipherIds))
    .all();
  for (const attachment of attachmentData) {
    const list = context.attachments.get(attachment.cipherId) ?? [];
    list.push(attachment);
    context.attachments.set(attachment.cipherId, list);
  }
}

/**
 * The content of an item, in the shape the clients expect.
 *
 * Upstream applies a few fixes for clients that crash on unexpected content
 * (`legacy_type_data_json`, src/db/models/cipher.rs:469): the first URI is
 * also given as `uri`, a secure note without a numeric type becomes type 0,
 * and an SSH key without its mandatory fields becomes null.
 */
function legacyTypeData(type: number, content: unknown): unknown {
  if (typeof content !== 'object' || content === null || Array.isArray(content)) {
    // Content that cannot be read becomes an empty object, which the mobile
    // clients can open.
    return {};
  }

  const data = { ...(content as Record<string, unknown>) };

  if (type === 1) {
    data['uri'] = null;
    const uris = data['uris'];
    if (Array.isArray(uris) && uris.length > 0) {
      // A URI's match value has to be a number or null.
      const fixed = uris.map((uri) => {
        if (typeof uri !== 'object' || uri === null || Array.isArray(uri)) return uri;
        const item = { ...(uri as Record<string, unknown>) };
        if (typeof item['match'] === 'string') {
          const parsed = Number.parseInt(item['match'], 10);
          item['match'] = Number.isNaN(parsed) ? null : parsed;
        }
        return item;
      });
      data['uris'] = fixed;
      const first = fixed[0];
      data['uri'] = typeof first === 'object' && first !== null && !Array.isArray(first)
        ? (first as Record<string, unknown>)['uri'] ?? null
        : null;
    }

    const revision = data['passwordRevisionDate'];
    if (typeof revision === 'string') {
      data['passwordRevisionDate'] = validateAndFormatDate(revision);
    }
  }

  if (type === 2 && typeof data['type'] !== 'number') {
    return { type: 0 };
  }

  if (type === 5) {
    const fingerprint = data['keyFingerprint'];
    const privateKey = data['privateKey'];
    const publicKey = data['publicKey'];
    if (typeof fingerprint !== 'string' || fingerprint === ''
      || typeof privateKey !== 'string' || privateKey === ''
      || typeof publicKey !== 'string' || publicKey === '') {
      return null;
    }
  }

  return data;
}

/**
 * The attachments of an item, as sync and the item routes list them
 * (upstream's `Attachment::to_json`, src/db/models/attachment.rs:82).
 *
 * An item without attachments answers null, not an empty list. The `url` is
 * the plain file route, which the web vault and the CLI fall back to when the
 * signed download route is not available.
 */
export function serializeAttachments(
  cipherId: string,
  context: CipherContext,
): Array<Record<string, unknown>> | null {
  const rows = context.attachments.get(cipherId);
  if (!rows || rows.length === 0) return null;

  return rows.map((attachment) => ({
    id: attachment.id,
    url: `/attachments/${attachment.cipherId}/${attachment.id}`,
    fileName: attachment.name,
    size: String(attachment.size),
    sizeName: displaySize(attachment.size),
    key: attachment.key,
    object: 'attachment',
  }));
}

/** Upstream's `get_display_size` (src/util.rs:408). */
export function displaySize(bytes: number): string {
  const units = ['bytes', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let size = bytes;
  let unit = 0;
  while (size > 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(2)} ${units[unit]}`;
}

/**
 * One item, in the shape the API returns it.
 *
 * The eight type fields are all present; only the one matching the item's
 * type is filled in, and for an item whose content is a sealed blob the
 * content is returned as it is stored, with the name left out.
 */
export function serializeCipher(
  cipher: typeof ciphers.$inferSelect,
  context: CipherContext,
): Record<string, unknown> {
  const permissions = context.permissions.get(cipher.id)
    ?? { edit: false, viewPassword: false, manage: false };

  const result: Record<string, unknown> = {
    object: 'cipherDetails',
    id: cipher.id,
    type: cipher.type,
    creationDate: formatDate(cipher.creationDate),
    revisionDate: formatDate(cipher.revisionDate),
    deletedDate: formatDate(cipher.deletedDate),
    reprompt: cipher.reprompt === 1 ? 1 : 0,
    organizationId: cipher.organizationId ?? null,
    key: cipher.key ?? null,
    // Upstream answers null when the item has no attachment, an array
    // otherwise (src/db/models/cipher.rs:269); only the web vault and the CLI
    // read this `url`, the clients download through the attachment routes.
    attachments: serializeAttachments(cipher.id, context),
    organizationUseTotp: true,
    collectionIds: context.collections.get(cipher.id) ?? [],
    name: cipher.name ?? null,
    notes: cipher.notes ?? null,
    fields: serializeFields(cipher.fields),
    passwordHistory: serializePasswordHistory(cipher.passwordHistory),

    // The fields that belong to the user asking.
    folderId: context.folders.get(cipher.id) ?? null,
    favorite: context.favorites.has(cipher.id),
    archivedDate: formatDate(context.archived.get(cipher.id)),
    edit: permissions.edit,
    viewPassword: permissions.viewPassword,
    permissions: {
      delete: permissions.edit,
      restore: permissions.edit,
    },
  };

  // The type fields, all null until the matching one is filled in.
  for (const field of TYPE_FIELDS) {
    result[field] = null;
  }

  const content = parseJson(cipher.data);
  if (isBlobValue(content)) {
    // A sealed blob holds everything, the name included.
    result['data'] = cipher.data;
    result['name'] = null;
    return result;
  }

  const field = TYPE_FIELD[cipher.type];
  if (!field) {
    // An item of an unknown type keeps all its type fields null.
    return result;
  }

  result[field] = legacyTypeData(cipher.type, content);
  return result;
}

/**
 * The content of an item for the type it has, and the fields that go with it.
 *
 * Upstream stores the content of every type in one column and picks the field
 * that matches the type (src/api/core/ciphers.rs:822).
 */
export function cipherTypeData(
  type: number,
  body: Record<string, unknown>,
): {
  data: string | null;
  name: string | null;
  notes: string | null;
  fields: string | null;
  passwordHistory: string | null;
} | null {
  const field = TYPE_FIELD[type];
  if (!field) return null;

  // A sealed blob holds everything, so the type fields are not used at all.
  if (typeof body['data'] === 'string' && isBlobValue(parseJson(body['data']))) {
    return {
      data: body['data'],
      name: null,
      notes: null,
      fields: null,
      passwordHistory: null,
    };
  }

  const value = body[field];
  if (value === undefined || value === null) return null;

  return {
    data: JSON.stringify(value),
    name: typeof body['name'] === 'string' ? body['name'] : null,
    notes: typeof body['notes'] === 'string' ? body['notes'] : null,
    fields: body['fields'] === undefined || body['fields'] === null
      ? null
      : JSON.stringify(body['fields']),
    passwordHistory: body['passwordHistory'] === undefined || body['passwordHistory'] === null
      ? null
      : JSON.stringify(body['passwordHistory']),
  };
}
