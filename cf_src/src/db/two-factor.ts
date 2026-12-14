/**
 * Queries over the user's two-factor methods.
 *
 * Upstream keeps the implementation-only types (the email verification
 * challenge, the various login challenges) above 1000, so
 * `TwoFactor::find_by_user` filters them out with `atype < 1000`
 * (src/db/models/two_factor.rs:133). Everything that asks "which methods does
 * this user have" has to go through here, or a pending setup would be counted
 * as a method the user can log in with.
 */
import { and, eq, lt } from 'drizzle-orm';
import type { Database } from '../db';
import { devices, twofactor, users } from '../db/schema';

/** Upstream's TwoFactorType. */
export const TWO_FACTOR_TYPE_AUTHENTICATOR = 0;
export const TWO_FACTOR_TYPE_EMAIL = 1;
export const TWO_FACTOR_TYPE_REMEMBER = 5;
export const TWO_FACTOR_TYPE_RECOVERY_CODE = 8;

/**
 * Upstream's TwoFactorType::EmailVerificationChallenge.
 *
 * The type is above 1000, so it is an implementation detail: the record that
 * holds the code sent while email 2FA is being set up. It is not a method the
 * user can log in with.
 */
export const TWO_FACTOR_TYPE_EMAIL_VERIFICATION_CHALLENGE = 1002;

/**
 * The boundary between a method a user can log in with and an internal
 * implementation type.
 */
export const TWO_FACTOR_IMPLEMENTATION_TYPE_BOUNDARY = 1000;

/** A two-factor row. */
export type TwoFactorRow = typeof twofactor.$inferSelect;

/**
 * The two-factor methods a user has enabled, in the sense of "methods they can
 * log in with". Internal types are excluded.
 *
 * Upstream is the same `atype < 1000` filter (src/db/models/two_factor.rs:133).
 */
export async function findTwoFactorMethods(db: Database, userId: string): Promise<TwoFactorRow[]> {
  return db.select().from(twofactor)
    .where(and(eq(twofactor.userId, userId), lt(twofactor.type, TWO_FACTOR_IMPLEMENTATION_TYPE_BOUNDARY)))
    .all();
}

/**
 * One two-factor method of a given type, or null when the user has none.
 */
export async function findTwoFactorByType(
  db: Database,
  userId: string,
  type: number,
): Promise<TwoFactorRow | null> {
  const row = await db.select().from(twofactor)
    .where(and(eq(twofactor.userId, userId), eq(twofactor.type, type)))
    .get();
  return row ?? null;
}

/**
 * Whether a method can actually be used right now.
 *
 * Upstream (src/api/core/two_factor/mod.rs:35) checks each method against the
 * server's configuration: the email method needs mail to be able to send the
 * code, and the methods this server does not implement are never usable.
 *
 * Only the methods cf_src implements are listed here. The authenticator works
 * on its own; the email method needs mail configured.
 */
export function isTwoFactorProviderUsable(type: number, mailEnabled: boolean): boolean {
  switch (type) {
    case TWO_FACTOR_TYPE_AUTHENTICATOR:
      return true;
    case TWO_FACTOR_TYPE_EMAIL:
      return mailEnabled;
    default:
      // Every other type is either a method this server does not implement,
      // or an internal one.
      return false;
  }
}

/**
 * The methods a user can log in with right now.
 *
 * A method that is disabled, or that the server cannot use, is left out, so
 * a client is never asked for a code it could not get.
 */
export function usableTwoFactorProviders(
  providers: TwoFactorRow[],
  mailEnabled: boolean,
): TwoFactorRow[] {
  return providers.filter((provider) =>
    provider.enabled === 1 && isTwoFactorProviderUsable(provider.type, mailEnabled)
  );
}

/**
 * Take a user out of the 2FA state entirely.
 *
 * Upstream does this in two places: when a recovery code is used
 * (src/api/identity.rs:1068) and when an administrator removes a user's 2FA
 * (src/api/admin.rs:552). Both remove every second factor the user has,
 * including the internal ones such as a pending email setup, because upstream's
 * `delete_all_by_user` does not filter by type.
 *
 * No device may keep skipping the second factor once it is gone, so every
 * remember token is cleared too, and the recovery code is thrown away.
 *
 * The three changes are one batch, so the account cannot end up half
 * cleared: if one of the statements fails, none of them is applied.
 */
export async function removeAllTwoFactor(db: Database, userId: string): Promise<void> {
  await db.batch([
    db.delete(twofactor).where(eq(twofactor.userId, userId)),
    db.update(devices).set({ twofactorRemember: null }).where(eq(devices.userId, userId)),
    db.update(users)
      .set({ totpRecover: null, updatedAt: Math.floor(Date.now() / 1000) })
      .where(eq(users.id, userId)),
  ]);
}
