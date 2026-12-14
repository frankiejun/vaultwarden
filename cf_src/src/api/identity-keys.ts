/**
 * The `UserDecryptionOptions` object the identity token response carries.
 *
 * The official clients refuse a login response without it: the extension and
 * the desktop app both throw "User Decryption Options are required for client
 * initialization" when it is missing, before they can even store the session.
 *
 * This is the PascalCase sibling of the `userDecryption` object in the sync
 * response (`src/api/sync.ts`): upstream has one of each, with different
 * casing, and the clients read both.
 */
import type { users } from '../db/schema';

/**
 * The token response's `userDecryptionOptions` (upstream
 * `src/api/identity.rs:754-771`).
 */
export function userDecryptionOptions(user: typeof users.$inferSelect): Record<string, unknown> {
  const hasMasterPassword = Boolean(user.passwordHash);
  return {
    HasMasterPassword: hasMasterPassword,
    MasterPasswordUnlock: hasMasterPassword
      ? {
        Kdf: {
          KdfType: user.clientKdfType,
          Iterations: user.clientKdfIter,
          Memory: user.clientKdfMemory,
          Parallelism: user.clientKdfParallelism,
        },
        // Named inconsistently upstream, which sends both; the clients read
        // either. Upstream stores a missing key as an empty string rather than
        // null, and the clients require a string.
        MasterKeyEncryptedUserKey: user.akey ?? '',
        MasterKeyWrappedUserKey: user.akey ?? '',
        // Upstream's GetMasterPasswordSalt: the normalized address.
        Salt: (user.email ?? '').trim().toLowerCase(),
      }
      : null,
    Object: 'userDecryptionOptions',
  };
}

/**
 * The token response's `AccountKeys` (upstream's `User::account_keys_json`,
 * `src/db/models/user.rs:356`), null without a key pair.
 *
 * cf_src has no v2 signing keys, so the signed public key, the signature key
 * pair and the security state are null on every account.
 */
export function accountKeys(user: typeof users.$inferSelect): Record<string, unknown> | null {
  if (user.privateKey === null) return null;
  return {
    publicKeyEncryptionKeyPair: {
      wrappedPrivateKey: user.privateKey,
      publicKey: user.publicKey,
      signedPublicKey: null,
      object: 'publicKeyEncryptionKeyPair',
    },
    securityState: null,
    signatureKeyPair: null,
    object: 'privateKeys',
  };
}
