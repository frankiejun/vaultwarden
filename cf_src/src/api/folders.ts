import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { folders, foldersCiphers } from '../db/schema';
import { eq, and } from 'drizzle-orm';
import { serializeFolder } from './list-serialize';

const foldersRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

foldersRouter.use('*', authMiddleware());

/**
 * GET /api/folders - List all folders
 *
 * Upstream answers with `{ data, object: "list", continuationToken: null }`
 * (src/api/core/folders.rs:18).
 */
foldersRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const userFolders = await db.select().from(folders)
    .where(eq(folders.userId, userId))
    .all();

  return c.json({
    data: userFolders.map(serializeFolder),
    object: 'list',
    continuationToken: null,
  });
});

/**
 * GET /api/folders/:id
 */
foldersRouter.get('/:id', async (c) => {
  const userId = c.get('userId');
  const folderId = c.req.param('id');
  const db = getDb(c.env);

  const folder = await db.select().from(folders)
    .where(and(eq(folders.id, folderId), eq(folders.userId, userId)))
    .get();

  if (!folder) {
    return c.json({ error: 'Folder not found' }, 404);
  }

  return c.json(serializeFolder(folder));
});

/**
 * POST /api/folders
 */
foldersRouter.post('/', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ name?: string; id?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const folderId = body.id || crypto.randomUUID();

  const newFolder = {
    id: folderId,
    userId: userId,
    name: body.name || '',
    createdAt: now,
    updatedAt: now,
  };

  await db.insert(folders).values(newFolder).run();

  return c.json(serializeFolder({ ...newFolder }));
});

/**
 * PUT /api/folders/:id
 */
foldersRouter.put('/:id', async (c) => {
  const userId = c.get('userId');
  const folderId = c.req.param('id');
  const body = await c.req.json<{ name?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const existing = await db.select().from(folders)
    .where(and(eq(folders.id, folderId), eq(folders.userId, userId)))
    .get();

  if (!existing) {
    return c.json({ error: 'Folder not found' }, 404);
  }

  await db.update(folders)
    .set({ name: body.name || existing.name, updatedAt: now })
    .where(eq(folders.id, folderId))
    .run();

  return c.json(serializeFolder({
    ...existing,
    name: body.name || existing.name,
    updatedAt: now,
  }));
});

/**
 * DELETE /api/folders/:id
 */
foldersRouter.delete('/:id', async (c) => {
  const userId = c.get('userId');
  const folderId = c.req.param('id');
  const db = getDb(c.env);

  // Remove folder
  await db.delete(folders)
    .where(and(eq(folders.id, folderId), eq(folders.userId, userId)))
    .run();

  // Remove folder-cipher associations
  await db.delete(foldersCiphers)
    .where(eq(foldersCiphers.folderId, folderId))
    .run();

  return c.text('');
});

export default foldersRouter;
