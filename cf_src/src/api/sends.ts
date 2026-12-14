import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { sends } from '../db/schema';
import { eq, and, sql } from 'drizzle-orm';
import { serializeSend } from './list-serialize';
import { accessSendFile, createFileSend, uploadFileSend } from './send-files';

const sendsRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

// The file routes that create or upload need the session; the v2 create and
// the upload are registered here, above the `/` and `/:id` routes, so Hono's
// in-order matching never reads `file` as a send id. They carry the session
// check themselves, because the router-wide `use('*')` below only applies to
// routes registered after it. The anonymous file download lives on its own
// router (below) and is mounted before this one.
sendsRouter.post('/file/v2', authMiddleware(), createFileSend);
sendsRouter.post('/:id/file/:fileId', authMiddleware(), uploadFileSend);

// All send routes require authentication
sendsRouter.use('*', authMiddleware());

/**
 * GET /api/sends - List all sends
 *
 * Upstream returns every send the user has (src/api/core/sends.rs:199); a
 * send whose deletion date is still ahead is still listed.
 */
sendsRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const userSends = await db.select().from(sends)
    .where(eq(sends.userId, userId))
    .all();

  return c.json({
    data: userSends.map(serializeSend),
    object: 'list',
    continuationToken: null,
  });
});

/**
 * GET /api/sends/:id
 */
sendsRouter.get('/:id', async (c) => {
  const userId = c.get('userId');
  const sendId = c.req.param('id');
  const db = getDb(c.env);

  const send = await db.select().from(sends)
    .where(and(eq(sends.uuid, sendId), eq(sends.userId, userId)))
    .get();

  if (!send) {
    return c.json({ error: 'Send not found' }, 404);
  }

  return c.json(serializeSend(send));
});

/**
 * POST /api/sends - Create a new send
 */
sendsRouter.post('/', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const sendId = body.id || crypto.randomUUID();

  const newSend = {
    uuid: sendId,
    userId: userId,
    organizationId: body.organizationId || null,
    type: body.type,
    name: body.name,
    notes: body.notes || null,
    data: body.data ? JSON.stringify(body.data) : null,
    key: body.key || null,
    text: body.text ? JSON.stringify(body.text) : null,
    file: body.file ? JSON.stringify(body.file) : null,
    deleterId: null,
    deletionDate: body.deletionDate ? Math.floor(new Date(body.deletionDate).getTime() / 1000) : null,
    expirationDate: body.expirationDate ? Math.floor(new Date(body.expirationDate).getTime() / 1000) : null,
    expired: 0,
    hideEmail: body.hideEmail ? 1 : 0,
    accessCount: 0,
    maxAccessCount: body.maxAccessCount || null,
    creationDate: now,
    revisionDate: now,
  };

  await db.insert(sends).values(newSend).run();

  return c.json(serializeSend(newSend));
});

/**
 * PUT /api/sends/:id - Update a send
 */
sendsRouter.put('/:id', async (c) => {
  const userId = c.get('userId');
  const sendId = c.req.param('id');
  const body = await c.req.json();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const existing = await db.select().from(sends)
    .where(and(eq(sends.uuid, sendId), eq(sends.userId, userId)))
    .get();

  if (!existing) {
    return c.json({ error: 'Send not found' }, 404);
  }

  await db.update(sends)
    .set({
      name: body.name ?? existing.name,
      notes: body.notes !== undefined ? body.notes : existing.notes,
      data: body.data ? JSON.stringify(body.data) : existing.data,
      key: body.key !== undefined ? body.key : existing.key,
      text: body.text ? JSON.stringify(body.text) : existing.text,
      file: body.file ? JSON.stringify(body.file) : existing.file,
      deletionDate: body.deletionDate ? Math.floor(new Date(body.deletionDate).getTime() / 1000) : existing.deletionDate,
      expirationDate: body.expirationDate ? Math.floor(new Date(body.expirationDate).getTime() / 1000) : existing.expirationDate,
      hideEmail: body.hideEmail !== undefined ? (body.hideEmail ? 1 : 0) : existing.hideEmail,
      maxAccessCount: body.maxAccessCount !== undefined ? body.maxAccessCount : existing.maxAccessCount,
      revisionDate: now,
    })
    .where(eq(sends.uuid, sendId))
    .run();

  const updated = await db.select().from(sends).where(eq(sends.uuid, sendId)).get();
  return c.json(serializeSend(updated!));
});

/**
 * DELETE /api/sends/:id - Delete a send
 */
sendsRouter.delete('/:id', async (c) => {
  const userId = c.get('userId');
  const sendId = c.req.param('id');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  // Soft delete - set deletion date
  await db.update(sends)
    .set({
      deletionDate: now,
      revisionDate: now,
    })
    .where(and(eq(sends.uuid, sendId), eq(sends.userId, userId)))
    .run();

  return c.text('');
});

/**
 * DELETE /api/sends - Delete multiple sends
 */
sendsRouter.delete('/', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ ids: string[] }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  if (body.ids && body.ids.length > 0) {
    await db.update(sends)
      .set({ deletionDate: now, revisionDate: now })
      .where(and(
        eq(sends.userId, userId),
        sql`${sends.uuid} IN (${sql.join(body.ids.map(id => sql`${id}`), sql`, `)})`
      ))
      .run();
  }

  return c.text('');
});

/**
 * POST /api/sends/:id/remove-password - Remove password from send
 */
sendsRouter.post('/:id/remove-password', async (c) => {
  const userId = c.get('userId');
  const sendId = c.req.param('id');
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(sends)
    .set({
      key: null,
      revisionDate: now,
    })
    .where(and(eq(sends.uuid, sendId), eq(sends.userId, userId)))
    .run();

  return c.json({});
});

/**
 * GET /api/sends/access/:id - Access a send (public endpoint, no auth required)
 */
// Note: This should be registered WITHOUT authMiddleware in the main router
const accessRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

// The anonymous file routes come before the catch-all `/access/:id`: a visitor
// with a Send access token downloads a file, and must not need a session.
accessRouter.post('/access/file/:fileId', accessSendFile);
accessRouter.get('/access/:id', async (c) => {
  const sendId = c.req.param('id');
  const db = getDb(c.env);

  const send = await db.select().from(sends)
    .where(and(
      eq(sends.uuid, sendId),
      eq(sends.expired, 0),
      sql`${sends.deletionDate} IS NULL OR ${sends.deletionDate} = 0`
    ))
    .get();

  if (!send) {
    return c.json({ error: 'Send not found or expired' }, 404);
  }

  // Check expiration
  if (send.expirationDate && send.expirationDate < Math.floor(Date.now() / 1000)) {
    return c.json({ error: 'Send has expired' }, 400);
  }

  // Check access count
  if (send.maxAccessCount && (send.accessCount || 0) >= send.maxAccessCount) {
    return c.json({ error: 'Send has exceeded maximum access count' }, 400);
  }

  // Increment access count
  await db.update(sends)
    .set({ accessCount: (send.accessCount || 0) + 1 })
    .where(eq(sends.uuid, sendId))
    .run();

  return c.json({
    id: send.uuid,
    type: send.type,
    name: send.name,
    notes: send.notes,
    key: send.key,
    text: send.text ? JSON.parse(send.text) : null,
    file: send.file ? JSON.parse(send.file) : null,
    hasPassword: !!send.key,
    maxAccessCount: send.maxAccessCount,
    accessCount: (send.accessCount || 0) + 1,
    expirationDate: send.expirationDate ? new Date(send.expirationDate * 1000).toISOString() : null,
    creationDate: send.creationDate ? new Date(send.creationDate * 1000).toISOString() : null,
    revisionDate: send.revisionDate ? new Date(send.revisionDate * 1000).toISOString() : null,
  });
});

export { sendsRouter, accessRouter };
export default sendsRouter;
