/**
 * File downloads for attachments and Send files.
 *
 * Both are reached with a short-lived token in the query string rather than the
 * access token, because the browser fetches the URL the API handed it without
 * adding an Authorization header:
 *
 * - `GET /attachments/:cipherId/:fileId?token=` — an attachment's bytes
 *   (upstream src/api/web.rs:228)
 * - `GET /api/sends/:sendId/:fileId?t=` — a Send file's bytes
 *   (upstream src/api/core/sends.rs:509)
 *
 * The token names the file it is good for, so a token for one file cannot be
 * replayed against another. Attachment bytes live in R2 under
 * `{cipher_id}/{attachment_id}` and Send files under `{send_id}/{file_id}`.
 */
import { Hono, type Context } from 'hono';
import type { Env } from '../env';
import { verifyAttachmentDownloadToken, verifySendDownloadToken } from '../auth/file-tokens';

const files = new Hono<{ Bindings: Env }>();

/** Stream an R2 object back as the bytes the client asked for. */
async function serveObject(c: Context<{ Bindings: Env }>, key: string): Promise<Response> {
  const object = await c.env.R2.get(key);
  if (!object) return c.json({ error: 'Not found' }, 404);

  // The name is not in the headers: an attachment's filename is part of the
  // encrypted payload, and a Send's filename is in its fetched record. The
  // client saves the file under the name it already knows.
  return new Response(object.body, {
    status: 200,
    headers: {
      'Content-Type': object.httpMetadata?.contentType || 'application/octet-stream',
      'Content-Length': String(object.size),
      'Cache-Control': 'no-store',
    },
  });
}

/** `GET /attachments/:cipherId/:fileId?token=` */
files.get('/attachments/:cipherId/:fileId', async (c) => {
  const token = c.req.query('token') ?? '';
  if (!token) return c.json({ error: 'Not found' }, 404);

  const claims = await verifyAttachmentDownloadToken(c.env, token);
  if (!claims) return c.json({ error: 'Not found' }, 404);
  if (claims.cipherId !== c.req.param('cipherId') || claims.attachmentId !== c.req.param('fileId')) {
    return c.json({ error: 'Not found' }, 404);
  }

  return serveObject(c, `${claims.cipherId}/${claims.attachmentId}`);
});

/** `GET /api/sends/:sendId/:fileId?t=` */
files.get('/api/sends/:sendId/:fileId', async (c) => {
  const token = c.req.query('t') ?? '';
  if (!token) return c.json({ error: 'Not found' }, 404);

  const claims = await verifySendDownloadToken(c.env, token);
  if (!claims) return c.json({ error: 'Not found' }, 404);
  if (claims.sendId !== c.req.param('sendId') || claims.fileId !== c.req.param('fileId')) {
    return c.json({ error: 'Not found' }, 404);
  }

  return serveObject(c, `${claims.sendId}/${claims.fileId}`);
});

export default files;
