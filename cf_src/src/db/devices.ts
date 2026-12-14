import { eq } from 'drizzle-orm';
import type { Database } from './index';
import { devices } from './schema';

/**
 * Drop every remember token a user holds.
 *
 * Upstream calls this whenever a 2FA method is removed (authenticator.rs,
 * admin.rs, organizations.rs), so no device can keep skipping the factors that
 * remain. Enabling a method deliberately does not call it.
 */
export async function clearTwoFactorRememberByUser(db: Database, userId: string): Promise<void> {
  await db.update(devices)
    .set({ twofactorRemember: null })
    .where(eq(devices.userId, userId))
    .run();
}
