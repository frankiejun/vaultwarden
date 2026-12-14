/**
 * Prelogin: tell a client which KDF to stretch the master password with.
 *
 * Upstream answers with the user's own settings (src/api/core/accounts.rs:2248).
 * For an address that is not registered it picks one of a few common settings
 * with a keyed hash of the address, so the answer is stable between requests
 * but does not confirm whether the account exists.
 *
 * The field names are the lowercase ones upstream uses, which is also what the
 * official clients parse: Bitwarden's own PreloginResponse has lowercase
 * members, and vaultwarden has answered this way for years against those
 * clients.
 */
import { eq } from 'drizzle-orm';
import type { Database } from '../db';
import { users } from '../db/schema';
import { loadOrCreateRSAKeys } from './jwt';

/** Upstream's UserKdfType. */
export const KDF_TYPE_PBKDF2 = 0;
export const KDF_TYPE_ARGON2ID = 1;

/** Upstream's client KDF iteration default (CONFIG.client_kdf_iter). */
export const DEFAULT_CLIENT_KDF_ITERATIONS = 600000;

/** The KDF settings a client should use. */
export interface KdfSettings {
  kdf: number;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
}

/**
 * The settings an unregistered address is answered with.
 *
 * The same list as upstream, with the default appearing twice so it comes up
 * more often.
 */
const UNKNOWN_EMAIL_KDF_SETTINGS: KdfSettings[] = [
  { kdf: KDF_TYPE_PBKDF2, kdfIterations: DEFAULT_CLIENT_KDF_ITERATIONS, kdfMemory: null, kdfParallelism: null },
  { kdf: KDF_TYPE_PBKDF2, kdfIterations: DEFAULT_CLIENT_KDF_ITERATIONS, kdfMemory: null, kdfParallelism: null },
  { kdf: KDF_TYPE_PBKDF2, kdfIterations: 100000, kdfMemory: null, kdfParallelism: null },
  { kdf: KDF_TYPE_PBKDF2, kdfIterations: 5000, kdfMemory: null, kdfParallelism: null },
  { kdf: KDF_TYPE_ARGON2ID, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 },
  { kdf: KDF_TYPE_ARGON2ID, kdfIterations: 6, kdfMemory: 32, kdfParallelism: 4 },
];

/**
 * The secret the unknown-address hash is keyed with.
 *
 * Upstream derives it from the server's RSA private key (src/auth.rs:110), so
 * it is stable across restarts without storing a separate secret. The same is
 * done here: the RSA key pair lives in KV and is created on first use.
 */
async function preloginKey(kv: KVNamespace): Promise<CryptoKey> {
  const keyPair = await loadOrCreateRSAKeys(kv);

  // The private key is stored as JWK; its PKCS8 bytes are the material the
  // HMAC is keyed with, the same way upstream keys it with the PEM bytes.
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
  const derived = await crypto.subtle.sign(
    { name: 'HMAC', hash: 'SHA-256' },
    await crypto.subtle.importKey(
      'raw',
      pkcs8,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    ),
    new TextEncoder().encode('prelogin-kdf'),
  );

  return crypto.subtle.importKey(
    'raw',
    derived,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
}

/**
 * The index into the settings list for an address, derived from a keyed hash
 * of it, so the same address always gets the same answer.
 */
async function unknownEmailIndex(email: string, kv: KVNamespace): Promise<number> {
  const key = await preloginKey(kv);
  const tag = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(email)),
  );
  // The first two bytes, big endian, as upstream does.
  const value = (tag[0]! << 8) | tag[1]!;
  return value % UNKNOWN_EMAIL_KDF_SETTINGS.length;
}

/**
 * The KDF settings for an address.
 *
 * A registered address gets its own settings. An address that is not
 * registered gets one of the common ones, picked by a keyed hash.
 */
export async function preloginKdfSettings(db: Database, kv: KVNamespace, email: string): Promise<KdfSettings> {
  const normalized = email.trim().toLowerCase();

  const user = await db.select({
    clientKdfType: users.clientKdfType,
    clientKdfIter: users.clientKdfIter,
    clientKdfMemory: users.clientKdfMemory,
    clientKdfParallelism: users.clientKdfParallelism,
  }).from(users).where(eq(users.email, normalized)).get();

  if (user) {
    return {
      kdf: user.clientKdfType ?? KDF_TYPE_PBKDF2,
      kdfIterations: user.clientKdfIter ?? DEFAULT_CLIENT_KDF_ITERATIONS,
      kdfMemory: user.clientKdfMemory ?? null,
      kdfParallelism: user.clientKdfParallelism ?? null,
    };
  }

  const index = await unknownEmailIndex(normalized, kv);
  return UNKNOWN_EMAIL_KDF_SETTINGS[index]!;
}

/**
 * The prelogin response body, in the shape upstream answers with.
 */
export function preloginResponse(settings: KdfSettings) {
  return {
    kdf: settings.kdf,
    kdfIterations: settings.kdfIterations,
    kdfMemory: settings.kdfMemory,
    kdfParallelism: settings.kdfParallelism,
    kdfSettings: {
      iterations: settings.kdfIterations,
      kdfType: settings.kdf,
      memory: settings.kdfMemory,
      parallelism: settings.kdfParallelism,
    },
    salt: null,
  };
}
