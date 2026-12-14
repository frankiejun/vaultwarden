/**
 * `GET /api/users/:id/public-key`.
 *
 * A client uses another account's public key when sharing an item with them.
 * The route sits under `/api/users`, outside the `/api/accounts` router that
 * holds the rest of the account endpoints, so it is mounted separately.
 *
 * Upstream answers 404 both for an account that does not exist and for one
 * that has no key pair (src/api/core/accounts.rs:870).
 */
import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { users } from '../db/schema';
import { eq } from 'drizzle-orm';

const usersRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

usersRouter.use('*', authMiddleware());

usersRouter.get('/:id/public-key', async (c) => {
  const targetId = c.req.param('id');
  const db = getDb(c.env);

  const user = await db.select({ id: users.id, publicKey: users.publicKey })
    .from(users).where(eq(users.id, targetId)).get();
  if (!user) {
    return c.json({ error: "User doesn't exist" }, 404);
  }
  if (!user.publicKey) {
    return c.json({ error: 'User has no public_key' }, 404);
  }

  return c.json({ userId: user.id, publicKey: user.publicKey, object: 'userKey' });
});

export default usersRouter;
