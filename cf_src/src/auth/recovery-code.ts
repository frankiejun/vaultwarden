/**
 * The recovery code: the way back into an account when every other second
 * factor is out of reach.
 *
 * Upstream stores it on the user row (src/db/models/user.rs:57) and generates
 * it when a second factor is enabled (src/api/core/two_factor/mod.rs:117).
 * The code is 20 random bytes in base32, which is 32 characters.
 */
import { eq } from 'drizzle-orm';
import type { Database } from '../db';
import { users } from '../db/schema';
import { base32Encode } from './totp';
import { constantTimeStringEqual } from '../util';

/** How many random bytes the code is made of. Upstream uses 20. */
const RECOVERY_CODE_BYTES = 20;

/**
 * Make sure the user has a recovery code, and return it.
 *
 * A code that is already there is kept: enabling a second method must not
 * replace the code the user has already written down.
 */
export async function ensureRecoveryCode(db: Database, userId: string): Promise<string | null> {
  const user = await db.select({ recover: users.totpRecover })
    .from(users).where(eq(users.id, userId)).get();

  if (!user) return null;
  if (user.recover) return user.recover;

  const code = base32Encode(crypto.getRandomValues(new Uint8Array(RECOVERY_CODE_BYTES)));
  await db.update(users).set({ totpRecover: code }).where(eq(users.id, userId)).run();
  return code;
}

/**
 * Check a submitted recovery code against the one on file.
 *
 * Spaces and case do not matter, so the code can be typed as it was written
 * down. Upstream compares in constant time (src/db/models/user.rs:224).
 */
export function checkValidRecoveryCode(stored: string | null | undefined, submitted: string): boolean {
  if (!stored) return false;
  return constantTimeStringEqual(submitted, stored.toLowerCase());
}

/**
 * Put a submitted recovery code into the form it is compared in: no spaces,
 * trimmed, and lower case.
 *
 * Upstream does the same before the comparison
 * (src/api/identity.rs:1057).
 */
export function normalizeRecoveryCode(code: string): string {
  return code.replace(/ /g, '').trim().toLowerCase();
}
