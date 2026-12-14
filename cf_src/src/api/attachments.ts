/**
 * Attachments: the file endpoints of an item.
 *
 * Upstream (src/api/core/ciphers.rs:1709-2158) splits an upload in two for the
 * v2 API: the client first asks to create the attachment record
 * (`POST /ciphers/:id/attachment/v2`), then uploads the bytes to the URL it
 * answers with (`POST /ciphers/:id/attachment/:attachmentId`, a multipart form
 * with a single `data` part). Downloading is the same shape: the client asks
 * for a URL (`GET /ciphers/:id/attachment/:attachmentId`) and fetches the file
 * from it. The legacy API does both in one multipart request.
 *
 * This port keeps the same flow. Attachment bytes live in R2 under
 * `{cipher_id}/{attachment_id}`, the same path upstream gives its own file
 * storage (src/db/models/attachment.rs:52).
 */
import type { Context } from 'hono';
import { eq } from 'drizzle-orm';
import type { Env, Variables } from '../env';
import type { Database } from '../db';
import { getDb } from '../db';
import { attachments, ciphers } from '../db/schema';
import { activeMembership, canReachCipherWithAccess, cipherPermissions, loadUserAccess } from './cipher-access';
import { cipherCollectionIds } from '../auth/guards';
import { buildCipherContext, displaySize, serializeCipher } from './cipher-serialize';
import { createAttachmentDownloadToken } from '../auth/file-tokens';
import { notifyUser, timestamp } from './notifications';
import { domainOrigin } from './web-vault';

/** The largest file any client can upload, matching upstream (sends.rs:41). */
const MAX_FILE_SIZE = 550_502_400; // 525 MiB
/**
 * Upstream accepts the actual size within 1 MiB of what the client announced.
 */
const SIZE_LEEWAY = 1024 * 1024;

type CipherRow = typeof ciphers.$inferSelect;
type AppContext = Context<{ Bindings: Env; Variables: Variables }>;

/** The user's access data, loaded once per attachment request. */
type UserAccess = Awaited<ReturnType<typeof loadUserAccess>>;

/** An authorized item, or the error response to send instead. */
type Authorization = { cipher: CipherRow } | { error: Response };

/**
 * Resolve an item and authorize the request against it.
 *
 * A write needs the item to be editable; the `adminRequest` flag of the v2
 * create picks the administrative check, which a member who may edit the whole
 * organization passes for any item in it (upstream `CipherAccessScope`).
 */
async function authorizeCipher(
  c: AppContext,
  cipherId: string,
  mode: 'read' | 'write',
  adminRequest: boolean,
): Promise<Authorization> {
  const db = getDb(c.env);
  const cipher = await db.select().from(ciphers).where(eq(ciphers.id, cipherId)).get();
  if (!cipher) return { error: c.json({ error: "Cipher doesn't exist" }, 404) };

  if (!cipher.organizationId) {
    if (cipher.userId !== c.get('userId')) {
      return { error: c.json({ error: 'Cipher is not accessible' }, 404) };
    }
    return { cipher };
  }

  const access = await loadUserAccess(db, c.get('userId'));
  const collectionIds = await cipherCollectionIds(db, cipher.id);
  if (!canReachCipherWithAccess(cipher, collectionIds, c.get('userId'), access)) {
    return { error: c.json({ error: 'Cipher is not accessible' }, 404) };
  }

  if (mode === 'read') return { cipher };
  if (adminRequest && mayEditWholeOrganization(access, cipher.organizationId)) {
    return { cipher };
  }
  if (!cipherPermissions(cipher, collectionIds, c.get('userId'), access).edit) {
    return { error: c.json({ error: 'Cipher is not write accessible' }, 403) };
  }
  return { cipher };
}

/** Whether the member may edit every item of the organization (Owner, Admin or access_all). */
function mayEditWholeOrganization(access: UserAccess, orgId: string): boolean {
  const membership = activeMembership(access, orgId);
  if (!membership) return false;
  return membership.accessAll
    || membership.type === 0 // Owner
    || membership.type === 1; // Admin
}

/** The owner columns an attachment row points at, taken from its item. */
function ownerColumns(cipher: CipherRow): { userId: string | null; organizationId: string | null } {
  return cipher.organizationId
    ? { userId: null, organizationId: cipher.organizationId }
    : { userId: cipher.userId, organizationId: null };
}

/** Bytes already stored for the item's owner. */
async function usedBytes(db: Database, cipher: CipherRow): Promise<number> {
  const owner = ownerColumns(cipher);
  const rows = owner.organizationId
    ? await db.select({ size: attachments.size }).from(attachments)
      .where(eq(attachments.organizationId, owner.organizationId)).all()
    : await db.select({ size: attachments.size }).from(attachments)
      .where(eq(attachments.userId, owner.userId!)).all();
  return rows.reduce((sum, row) => sum + (row.size ?? 0), 0);
}

/** The configured per-user attachment limit, in bytes. */
function attachmentLimitBytes(env: Env): number {
  const raw = env.USER_ATTACHMENT_LIMIT;
  if (raw === undefined || raw === '') return Infinity;
  const parsed = Number(raw);
  // 0 disables attachments, as upstream's `Some(0)` does (ciphers.rs:1777).
  if (!Number.isFinite(parsed) || parsed < 0) return Infinity;
  return parsed * 1024;
}

/**
 * Fails when `size` more bytes do not fit in the owner's attachment storage.
 * `sizeAdjust` credits bytes already counted, such as a v2 attachment's own
 * reserved row (upstream `check_attachment_space`, ciphers.rs:1759).
 */
async function checkAttachmentSpace(
  db: Database,
  env: Env,
  cipher: CipherRow,
  size: number,
  sizeAdjust: number,
): Promise<string | null> {
  const limit = attachmentLimitBytes(env);
  if (limit === 0) return 'Attachments are disabled';
  if (limit === Infinity) return null;

  const left = limit - await usedBytes(db, cipher) + sizeAdjust;
  if (left <= 0) return 'Attachment storage limit reached! Delete some attachments to free up space';
  if (size > left) return 'Attachment storage limit exceeded with this file';
  return null;
}

/** The item as the user's own GET /ciphers/:id answers it. */
async function cipherResponse(c: AppContext, cipher: CipherRow): Promise<Response> {
  const db = getDb(c.env);
  const stored = await db.select().from(ciphers).where(eq(ciphers.id, cipher.id)).get();
  const context = await buildCipherContext(db, c.get('userId'), [stored!]);
  return c.json(serializeCipher(stored!, context));
}

/** Read the multipart upload: a `data` file part and an optional `key` field. */
async function readUploadForm(c: AppContext): Promise<{ entry: File; key: string | null } | { error: string }> {
  let form: FormData;
  try {
    form = await c.req.formData();
  } catch {
    return { error: 'Invalid multipart form' };
  }

  const data = form.get('data');
  if (!(data instanceof File)) return { error: 'No filename provided' };
  const key = form.get('key');
  return { entry: data, key: typeof key === 'string' ? key : null };
}

/** An attachment row by id, failing with the message upstream uses. */
async function findAttachment(
  c: AppContext,
  cipherId: string,
  attachmentId: string,
): Promise<{ row: typeof attachments.$inferSelect } | { error: Response }> {
  const db = getDb(c.env);
  const row = await db.select().from(attachments).where(eq(attachments.id, attachmentId)).get();
  if (!row) return { error: c.json({ error: "Attachment doesn't exist" }, 404) };
  if (row.cipherId !== cipherId) return { error: c.json({ error: "Attachment doesn't belong to cipher" }, 404) };
  return { row };
}

/**
 * POST /ciphers/:id/attachment/v2 - Reserve an attachment and get its upload URL.
 *
 * Body: `{ key, fileName, fileSize, adminRequest? }`. The response is
 * upstream's `attachment-fileUpload` (ciphers.rs:1865); `cipherResponse` is the
 * item with its attachment list, so the client does not have to refetch it.
 */
export async function createAttachmentV2(c: AppContext): Promise<Response> {
  const cipherId = c.req.param('id')!;
  const body = await c.req.json<{
    key?: string;
    fileName?: string;
    fileSize?: number | string;
    adminRequest?: boolean;
  }>();

  const access = await authorizeCipher(c, cipherId, 'write', body.adminRequest === true);
  if ('error' in access) return access.error;
  const cipher = access.cipher;

  if (typeof body.key !== 'string' || body.key === '') return c.json({ error: 'No attachment key provided' }, 400);
  if (typeof body.fileName !== 'string' || body.fileName === '') return c.json({ error: 'No filename provided' }, 400);

  const fileSize = Number(body.fileSize);
  if (!Number.isFinite(fileSize) || fileSize < 0) {
    return c.json({ error: "Attachment size can't be negative" }, 400);
  }
  if (fileSize > MAX_FILE_SIZE) return c.json({ error: 'Max file size is 525 MB.' }, 400);

  const db = getDb(c.env);
  const spaceError = await checkAttachmentSpace(db, c.env, cipher, fileSize, 0);
  if (spaceError) return c.json({ error: spaceError }, 400);

  const attachmentId = crypto.randomUUID();
  const owner = ownerColumns(cipher);
  await db.insert(attachments).values({
    id: attachmentId,
    cipherId: cipher.id,
    userId: owner.userId,
    organizationId: owner.organizationId,
    name: body.fileName,
    size: fileSize,
    key: body.key,
    createdAt: Math.floor(Date.now() / 1000),
  }).run();

  await notifyAttachmentChanged(c, cipher);

  const stored = await db.select().from(ciphers).where(eq(ciphers.id, cipher.id)).get();
  const context = await buildCipherContext(db, c.get('userId'), [stored!]);

  return c.json({
    object: 'attachment-fileUpload',
    attachmentId,
    url: `/ciphers/${cipher.id}/attachment/${attachmentId}`,
    fileUploadType: 0, // Direct
    cipherResponse: serializeCipher(stored!, context),
  });
}

/**
 * POST /ciphers/:id/attachment/:attachmentId - Upload the attachment bytes.
 *
 * The record already exists (reserved by the v2 create route). The uploaded
 * size has to be within 1 MiB of the announced one; a larger mismatch removes
 * the record, as upstream does (ciphers.rs:1932). The v2 create already told
 * the clients the item changed, so this route does not notify again.
 */
export async function uploadAttachmentV2(c: AppContext): Promise<Response> {
  const cipherId = c.req.param('id')!;
  const attachmentId = c.req.param('attachmentId')!;

  const found = await findAttachment(c, cipherId, attachmentId);
  if ('error' in found) return found.error;

  const access = await authorizeCipher(c, cipherId, 'write', false);
  if ('error' in access) return access.error;
  const cipher = access.cipher;

  const form = await readUploadForm(c);
  if ('error' in form) return c.json({ error: form.error }, 400);

  const db = getDb(c.env);

  const size = form.entry.size;
  const spaceError = await checkAttachmentSpace(db, c.env, cipher, size, found.row.size);
  if (spaceError) return c.json({ error: spaceError }, 400);

  const minSize = found.row.size - SIZE_LEEWAY;
  const maxSize = found.row.size + SIZE_LEEWAY;
  if (size < minSize || size > maxSize) {
    await db.delete(attachments).where(eq(attachments.id, attachmentId)).run();
    await deleteAttachmentFile(c.env, cipherId, attachmentId);
    return c.json({
      error: `Attachment size mismatch (expected within [${minSize}, ${maxSize}], got ${size})`,
    }, 400);
  }

  if (size !== found.row.size) {
    await db.update(attachments).set({ size }).where(eq(attachments.id, attachmentId)).run();
  }

  await c.env.R2.put(attachmentKey(cipherId, attachmentId), form.entry.stream(), {
    httpMetadata: { contentType: form.entry.type || 'application/octet-stream' },
  });

  return c.body(null, 200);
}

/**
 * POST /ciphers/:id/attachment - Legacy upload in one multipart request.
 *
 * The record is created here, from the form's `key` and the file's name
 * (upstream `post_attachment`, ciphers.rs:2050).
 */
export async function createAttachmentLegacy(c: AppContext): Promise<Response> {
  const cipherId = c.req.param('id')!;
  const access = await authorizeCipher(c, cipherId, 'write', false);
  if ('error' in access) return access.error;
  const cipher = access.cipher;

  const form = await readUploadForm(c);
  if ('error' in form) return c.json({ error: form.error }, 400);
  if (!form.key) return c.json({ error: 'No attachment key provided' }, 400);

  const size = form.entry.size;
  const db = getDb(c.env);
  const spaceError = await checkAttachmentSpace(db, c.env, cipher, size, 0);
  if (spaceError) return c.json({ error: spaceError }, 400);

  const attachmentId = crypto.randomUUID();
  const owner = ownerColumns(cipher);
  await db.insert(attachments).values({
    id: attachmentId,
    cipherId: cipher.id,
    userId: owner.userId,
    organizationId: owner.organizationId,
    name: form.entry.name,
    size,
    key: form.key,
    createdAt: Math.floor(Date.now() / 1000),
  }).run();

  await c.env.R2.put(attachmentKey(cipherId, attachmentId), form.entry.stream(), {
    httpMetadata: { contentType: form.entry.type || 'application/octet-stream' },
  });

  await notifyAttachmentChanged(c, cipher);
  return cipherResponse(c, cipher);
}

/**
 * GET /ciphers/:id/attachment/:attachmentId - The signed download URL.
 *
 * Answers upstream's attachment object with a `url` that carries a short-lived
 * token, so the browser can fetch the file without the access token.
 */
export async function attachmentDownloadUrl(c: AppContext): Promise<Response> {
  const cipherId = c.req.param('id')!;
  const attachmentId = c.req.param('attachmentId')!;

  const found = await findAttachment(c, cipherId, attachmentId);
  if ('error' in found) return found.error;

  const access = await authorizeCipher(c, cipherId, 'read', false);
  if ('error' in access) return access.error;

  const token = await createAttachmentDownloadToken(c.env, cipherId, attachmentId);
  const url = `${domainOrigin(c.env.DOMAIN)}/attachments/${cipherId}/${attachmentId}?token=${encodeURIComponent(token)}`;
  return c.json(attachmentJson(found.row, url));
}

/**
 * DELETE /ciphers/:id/attachment/:attachmentId - Remove an attachment.
 *
 * Both the record and the file go, and the client is told the item changed
 * (upstream `delete_cipher_attachment_by_id`, ciphers.rs:2705).
 */
export async function deleteAttachment(c: AppContext): Promise<Response> {
  const cipherId = c.req.param('id')!;
  const attachmentId = c.req.param('attachmentId')!;

  const found = await findAttachment(c, cipherId, attachmentId);
  if ('error' in found) return found.error;

  const access = await authorizeCipher(c, cipherId, 'write', false);
  if ('error' in access) return access.error;
  const cipher = access.cipher;

  const db = getDb(c.env);
  await db.delete(attachments).where(eq(attachments.id, attachmentId)).run();
  await deleteAttachmentFile(c.env, cipherId, attachmentId);

  await notifyAttachmentChanged(c, cipher);
  return cipherResponse(c, cipher);
}

/** Tell the user's clients the item changed (upstream `notify_attachment_created`). */
async function notifyAttachmentChanged(c: AppContext, cipher: CipherRow): Promise<void> {
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  await db.update(ciphers).set({ revisionDate: now }).where(eq(ciphers.id, cipher.id)).run();
  await notifyUser(c.env, c.get('userId'), {
    Type: 0, // SyncCipherUpdate
    Payload: {
      Id: cipher.id,
      UserId: cipher.organizationId ? null : c.get('userId'),
      OrganizationId: cipher.organizationId ?? null,
      RevisionDate: timestamp(now),
    },
    ContextId: c.get('deviceId') ?? null,
  });
}

/** The R2 key of an attachment's bytes. */
export function attachmentKey(cipherId: string, attachmentId: string): string {
  return `${cipherId}/${attachmentId}`;
}

/** Remove an attachment's bytes, without failing the request when it cannot. */
export async function deleteAttachmentFile(env: Env, cipherId: string, attachmentId: string): Promise<void> {
  try {
    await env.R2.delete(attachmentKey(cipherId, attachmentId));
  } catch (error) {
    console.error(JSON.stringify({ event: 'attachment_file_delete_failed', cipherId, attachmentId, error: String(error) }));
  }
}

/** An attachment as the download route answers it. */
function attachmentJson(attachment: typeof attachments.$inferSelect, url: string): Record<string, unknown> {
  return {
    id: attachment.id,
    url,
    fileName: attachment.name,
    size: String(attachment.size),
    sizeName: displaySize(attachment.size),
    key: attachment.key,
    object: 'attachment',
  };
}
