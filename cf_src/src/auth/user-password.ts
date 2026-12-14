/**
 * Master password handling shared by the login flow and the sensitive
 * account endpoints.
 *
 * The client sends the master password hash it derived itself; the server
 * never sees the master password. What the server stores is a second hash of
 * that value (see auth/password-verifier.ts), so a stolen database does not
 * hand over anything a client could log in with.
 *
 * Upstream calls the same two steps `User::set_password` and
 * `User::check_valid_password` (src/db/models/user.rs:210, :243).
 */
import { eq } from 'drizzle-orm';
import type { Database } from '../db';
import { users } from '../db/schema';
import {
  createPasswordVerifier,
  needsRehash,
  SERVER_PASSWORD_ITERATIONS,
  verifyPasswordVerifier,
} from '../auth/password-verifier';

/** The parts of a user row this module needs. */
type UserWithPassword = typeof users.$inferSelect;

/**
 * Store a client's master password hash.
 *
 * `key` is the encrypted user key the client computed with the new password
 * (upstream's `new_key`); it is kept when given.
 *
 * The KDF parameters live in `client_kdf_*` and are the client's own; this
 * server-side pass has its own iteration count, stored inside the hash
 * string, so the two are never mixed up.
 */
export async function setUserPassword(
  db: Database,
  userId: string,
  clientHash: string,
  options: { key?: string; masterPasswordHint?: string | null; updatedAt?: number } = {},
): Promise<void> {
  const passwordHash = await createPasswordVerifier(clientHash);

  const changes: Partial<typeof users.$inferInsert> = {
    passwordHash,
    // Kept in step with the stored hash so the two cannot disagree. The salt
    // lives inside the hash string; this column is no longer read.
    passwordIterations: SERVER_PASSWORD_ITERATIONS,
    updatedAt: options.updatedAt ?? Math.floor(Date.now() / 1000),
  };
  if (options.key !== undefined) changes.akey = options.key;
  if (options.masterPasswordHint !== undefined) changes.masterPasswordHint = options.masterPasswordHint;

  await db.update(users).set(changes).where(eq(users.id, userId)).run();
}

/**
 * Check a submitted master password hash against a user's stored one.
 *
 * A user with no password on file, or with a stored value that is not in the
 * expected format, fails. The comparison runs the same amount of work either
 * way, so this does not leak whether the account exists.
 */
export async function checkValidPassword(
  user: Pick<UserWithPassword, 'passwordHash'> | null | undefined,
  submittedHash: string | undefined | null,
): Promise<boolean> {
  return verifyPasswordVerifier(submittedHash ?? '', user?.passwordHash ?? null);
}

/**
 * Whether a user's stored hash was made with a different iteration count than
 * the server currently uses, so it should be rewritten on their next login.
 */
export function passwordNeedsRehash(user: Pick<UserWithPassword, 'passwordHash'> | null | undefined): boolean {
  return needsRehash(user?.passwordHash ?? null);
}
