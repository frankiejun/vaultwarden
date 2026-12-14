/**
 * Send files: the v2 upload, the download URL and the access tokens.
 *
 * Upstream (src/api/core/sends.rs) splits a file Send the same way as an
 * attachment: `POST /sends/file/v2` creates the Send and answers an upload
 * URL, the client uploads the bytes to `POST /sends/:id/file/:fileId`, and a
 * visitor downloads with a short-lived token from
 * `GET /sends/:sendId/:fileId?t=`.
 *
 * The Send's `data` holds `{ id, size, fileName }` (upstream's `SendFileData`),
 * once the create has filled it in. The bytes live in R2 under
 * `{send_id}/{file_id}` (src/db/models/send.rs has no path, but upstream's
 * `save_temp_file(PathType::Sends, ..)` builds `{send_id}/{file_id}`).
 *
 * Only the file routes live here; the text Send routes stay in sends.ts, next
 * to the serializers they share with sync.
 */
import type { Context } from 'hono';
import { and, eq, lt } from 'drizzle-orm';
import type { Env, Variables } from '../env';
import { getDb } from '../db';
import { sends } from '../db/schema';
import { serializeSend } from './list-serialize';
import { createSendDownloadToken, verifySendAccessToken } from '../auth/file-tokens';
import { domainOrigin } from './web-vault';

/** The largest file any client can upload, matching upstream (sends.rs:41). */
const SIZE_525_MB = 550_502_400;

type AppContext = Context<{ Bindings: Env; Variables: Variables }>;

/** The `data` a file Send stores once its upload is prepared. */
interface SendFileData {
  id: string;
  size: number;
  fileName: string;
}

/** Read a Send file's stored `data`, or null when it is not a file Send's. */
function sendFileData(raw: string | null): SendFileData | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
    const record = parsed as Record<string, unknown>;
    if (typeof record['id'] !== 'string' || typeof record['fileName'] !== 'string') return null;
    const size = typeof record['size'] === 'number' ? record['size'] : Number(record['size']);
    if (!Number.isFinite(size)) return null;
    return { id: record['id'], size, fileName: record['fileName'] };
  } catch {
    return null;
  }
}

/** A 256-bit, globally unique file id, as upstream's `generate_send_file_id`. */
function generateSendFileId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * POST /api/sends/file/v2 - Create a file Send and get its upload URL.
 *
 * The body is the same `SendData` a text Send uses, with a `file` object that
 * carries `fileName`, plus the announced `fileLength`. The Send is stored
 * first, with its `data` set to the file id, size and name; the client then
 * uploads the bytes (upstream `post_send_file_v2`, sends.rs:251).
 */
export async function createFileSend(c: AppContext): Promise<Response> {
  const userId = c.get('userId');
  const body = await c.req.json<{
    type?: number;
    key?: string;
    name?: string;
    notes?: string;
    file?: { fileName?: string };
    fileLength?: number | string;
    maxAccessCount?: number | string;
    expirationDate?: string | null;
    deletionDate?: string;
    hideEmail?: boolean;
    disabled?: boolean;
    data?: unknown;
  }>();

  if (body.type !== 1) return c.json({ error: 'Send content is not a file' }, 400);

  const fileLength = Number(body.fileLength);
  if (!Number.isFinite(fileLength) || fileLength < 0) return c.json({ error: 'Invalid send length' }, 400);
  if (fileLength > SIZE_525_MB) return c.json({ error: 'Send storage limit exceeded with this file' }, 400);

  const fileName = body.file?.fileName;
  if (typeof fileName !== 'string' || fileName === '') return c.json({ error: 'Send data not provided' }, 400);

  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  // Upstream refuses a deletion date more than 31 days out (sends.rs:189).
  const deletionDate = body.deletionDate ? Math.floor(new Date(body.deletionDate).getTime() / 1000) : now + 7 * 86400;
  if (deletionDate > now + 31 * 86400) {
    return c.json({
      error: 'You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again.',
    }, 400);
  }

  const sendId = crypto.randomUUID();
  const fileId = generateSendFileId();
  const fileData: SendFileData = { id: fileId, size: fileLength, fileName };

  const newSend = {
    uuid: sendId,
    userId,
    organizationId: null,
    type: 1,
    name: body.name ?? '',
    notes: body.notes ?? null,
    data: JSON.stringify(fileData),
    key: body.key ?? null,
    text: null,
    file: null,
    deleterId: null,
    deletionDate,
    expirationDate: body.expirationDate ? Math.floor(new Date(body.expirationDate).getTime() / 1000) : null,
    expired: 0,
    hideEmail: body.hideEmail ? 1 : 0,
    accessCount: 0,
    maxAccessCount: body.maxAccessCount ? Number(body.maxAccessCount) : null,
    creationDate: now,
    revisionDate: now,
  };

  await db.insert(sends).values(newSend).run();

  return c.json({
    fileUploadType: 0, // Direct
    object: 'send-fileUpload',
    url: `/sends/${sendId}/file/${fileId}`,
    sendResponse: serializeSend(newSend),
  });
}

/**
 * POST /api/sends/:id/file/:fileId - Upload the bytes of a file Send.
 *
 * The announced size has to match exactly; a mismatch deletes the Send, as
 * upstream does (sends.rs:374). A file already stored under the same id is
 * refused rather than overwritten.
 */
export async function uploadFileSend(c: AppContext): Promise<Response> {
  const userId = c.get('userId');
  const sendId = c.req.param('id')!;
  const fileId = c.req.param('fileId')!;

  const db = getDb(c.env);
  const send = await db.select().from(sends)
    .where(and(eq(sends.uuid, sendId), eq(sends.userId, userId)))
    .get();
  if (!send) {
    return c.json({ error: 'Send not found. Unable to save the file.', error_description: 'Invalid send uuid or does not belong to user.' }, 404);
  }
  if (send.type !== 1) return c.json({ error: 'Send is not a file type send.' }, 400);

  const fileData = sendFileData(send.data);
  if (!fileData) return c.json({ error: 'Unable to decode send data as json.' }, 400);
  if (fileId !== fileData.id) {
    return c.json({ error: 'Send file does not match send data.', error_description: `Expected id ${fileData.id} got ${fileId}` }, 400);
  }

  let form: FormData;
  try {
    form = await c.req.formData();
  } catch {
    return c.json({ error: 'Send file name does not match or is not provided.' }, 400);
  }
  const entry = form.get('data');
  if (!(entry instanceof File)) return c.json({ error: 'Send file name does not match or is not provided.' }, 400);
  if (entry.name !== fileData.fileName) {
    return c.json({
      error: 'Send file name does not match.',
      error_description: `Expected file name '${fileData.fileName}' got '${entry.name}'`,
    }, 400);
  }

  const fileKey = `${sendId}/${fileId}`;
  const existing = await c.env.R2.head(fileKey);
  if (existing) return c.json({ error: 'File has already been uploaded.' }, 400);

  if (entry.size !== fileData.size) {
    await db.delete(sends).where(eq(sends.uuid, sendId)).run();
    await c.env.R2.delete(fileKey).catch(() => undefined);
    return c.json({
      error: 'Send file size does not match.',
      error_description: `Expected a file size of ${fileData.size} got ${entry.size}`,
    }, 400);
  }

  await c.env.R2.put(fileKey, entry.stream(), {
    httpMetadata: { contentType: entry.type || 'application/octet-stream' },
  });

  return c.body(null, 200);
}

/**
 * POST /api/sends/access/file/:fileId - An anonymous visitor asks to download a
 * Send's file.
 *
 * The request carries the Send access token from
 * `POST /identity/connect/token` (`grant_type=send_access`) as a Bearer. The
 * answer is upstream's `send-fileDownload`, whose `url` carries a short-lived
 * token (sends.rs:470).
 */
export async function accessSendFile(c: AppContext): Promise<Response> {
  const fileId = c.req.param('fileId')!;
  const accessId = c.req.header('Authorization')?.replace(/^Bearer /, '') ?? '';
  const sendId = await verifySendAccessForFile(c, accessId);
  if (!sendId) return c.json({ error: 'Send not found' }, 404);

  const db = getDb(c.env);
  const send = await db.select().from(sends).where(eq(sends.uuid, sendId)).get();
  if (!send) return c.json({ error: 'Send not found' }, 404);

  const fileData = sendFileData(send.data);
  if (!fileData || fileData.id !== fileId) return c.json({ error: 'Send not found' }, 404);

  const now = Math.floor(Date.now() / 1000);
  if (!sendAccessible(send, now)) return c.json({ error: 'Send not found' }, 404);

  // Upstream counts the download as an access here, not when the bytes are
  // fetched (sends.rs:446), and refuses once the maximum is used up. The
  // increment is conditional on the limit so two visitors racing cannot both
  // get past it.
  const update = send.maxAccessCount === null
    ? db.update(sends).set({ accessCount: (send.accessCount ?? 0) + 1 }).where(eq(sends.uuid, sendId))
    : db.update(sends)
      .set({ accessCount: (send.accessCount ?? 0) + 1 })
      .where(and(eq(sends.uuid, sendId), lt(sends.accessCount, send.maxAccessCount)));
  const result = await update.run();
  const changed = (result as { meta?: { changes?: number } }).meta?.changes ?? 0;
  if (send.maxAccessCount !== null && changed === 0) {
    return c.json({ error: 'Send not found' }, 404);
  }

  const token = await createSendDownloadToken(c.env, sendId, fileId);
  return c.json({
    object: 'send-fileDownload',
    id: fileId,
    url: `${domainOrigin(c.env.DOMAIN)}/api/sends/${sendId}/${fileId}?t=${encodeURIComponent(token)}`,
  });
}

/** A Send is accessible while neither expired, deleted nor past its expiration (upstream `is_accessible`). */
export function sendAccessible(
  send: { deletionDate: number | null; expirationDate: number | null; expired: number | null },
  now: number,
): boolean {
  if (send.expired === 1) return false;
  if (send.expirationDate && now >= send.expirationDate) return false;
  if (send.deletionDate && now >= send.deletionDate) return false;
  return true;
}

/** Verify the Bearer as a Send access token, returning the send id or null. */
async function verifySendAccessForFile(c: AppContext, token: string): Promise<string | null> {
  if (!token) return null;
  return verifySendAccessToken(c.env, token);
}

/**
 * Remove a Send's file from R2, without failing the caller when it cannot. A
 * Send that is a file Send stores its file id in `data`; a text Send has none.
 */
export async function deleteSendFile(env: Env, send: typeof sends.$inferSelect): Promise<void> {
  if (send.type !== 1) return;
  const fileData = sendFileData(send.data);
  if (!fileData) return;
  try {
    await env.R2.delete(`${send.uuid}/${fileData.id}`);
  } catch (error) {
    console.error(JSON.stringify({ event: 'send_file_delete_failed', sendId: send.uuid, error: String(error) }));
  }
}

/**
 * Remove every file a user's deleted Sends left behind. The rows are read
 * before the caller deletes them, so the file ids are still available.
 */
export async function deleteSendFilesForUser(env: Env, userId: string): Promise<void> {
  const db = getDb(env);
  const rows = await db.select().from(sends).where(eq(sends.userId, userId)).all();
  for (const send of rows) {
    await deleteSendFile(env, send);
  }
}
