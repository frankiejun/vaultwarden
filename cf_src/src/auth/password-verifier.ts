/**
 * Server-side hashing of the client's master password hash.
 *
 * Upstream vaultwarden hashes the client's `masterPasswordHash` a second time
 * before storing it: `User::set_password` (src/db/models/user.rs:243) runs
 * PBKDF2-HMAC-SHA256 over the submitted string's bytes with a per-user salt
 * and stores the digest in `password_hash`. The salt lives in its own column
 * and the iteration count in `password_iterations`.
 *
 * Here the salt and the iteration count travel inside the stored string
 * instead, so the format is self-describing and a future change of the
 * iteration count needs neither a schema change nor a data migration:
 *
 *     $s2$<iterations>$<base64 salt>$<base64 digest>
 *
 * The approach follows NodeWarden (src/services/password-verifier.ts), which
 * runs the same idea on Cloudflare Workers, with two deliberate differences:
 *
 *  - NodeWarden accepts a stored value that is not in this format by comparing
 *    it to the submitted value directly. We do not: anything that is not a
 *    well-formed `$s2$` value fails. There is no legacy format to support
 *    here, so accepting one would only widen what an attacker can try.
 *  - The iteration count is not read from the stored value and used as-is. It
 *    must be one this server accepts, so a corrupted row cannot make the
 *    server perform an arbitrary amount of work.
 */
import { constantTimeStringEqual } from '../util';

/**
 * The number of PBKDF2 iterations the server applies to the client's hash.
 *
 * This is a second hash of the client's master password hash, not the client's
 * own KDF: the client has already stretched the master password with its
 * configured KDF (600000 iterations by default upstream) before sending the
 * result, and this server-side pass only needs to make a stolen database
 * useless on its own.
 *
 * Upstream uses 600000 (CONFIG.password_iterations). Workers' free tier caps
 * CPU time per request, so this follows NodeWarden and uses 100000.
 */
export const SERVER_PASSWORD_ITERATIONS = 100000;

/**
 * The iteration counts a stored value may claim.
 *
 * Only the current one is accepted. A value with any other count fails
 * outright instead of being computed with, which keeps a malformed or
 * tampered row from dictating how much work the server does.
 *
 * To change the count later, raise SERVER_PASSWORD_ITERATIONS and add the
 * previous count here. Rows written with the old count then still verify, and
 * each owner rewrites their own row with the new count on their next login
 * (see needsRehash), so no data migration is needed.
 */
export const ALLOWED_SERVER_PASSWORD_ITERATIONS = [SERVER_PASSWORD_ITERATIONS];

const SALT_LENGTH = 32;
const DIGEST_LENGTH = 32;
const SCHEME = '$s2$';

/**
 * A salt of all zeroes, used when there is nothing to verify against.
 *
 * Verifying against a nonexistent account, or against a stored value that is
 * not in the expected format, still runs one PBKDF2 so the request takes the
 * same time either way. Without it, response time would tell an attacker
 * whether an address is registered.
 */
const DUMMY_SALT = new Uint8Array(SALT_LENGTH);

/** The client hash, as bytes, exactly as it will be hashed. */
function toBytes(clientHash: string): Uint8Array {
  return new TextEncoder().encode(clientHash);
}

/** Base64 of a byte string. */
function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** The bytes of a base64 string, or null when it is not valid base64. */
function fromBase64(value: string): Uint8Array | null {
  try {
    const binary = atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}

/** PBKDF2-HMAC-SHA256 over the client hash, returning the raw digest. */
async function pbkdf2(clientHash: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    toBytes(clientHash),
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    DIGEST_LENGTH * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Hash a client's master password hash for storage.
 *
 * The result is the whole `$s2$...` string, which goes into
 * `users.password_hash` unchanged.
 */
export async function createPasswordVerifier(clientHash: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const digest = await pbkdf2(clientHash, salt, SERVER_PASSWORD_ITERATIONS);
  return `${SCHEME}${SERVER_PASSWORD_ITERATIONS}$${toBase64(salt)}$${toBase64(digest)}`;
}

/** A stored value, split into its parts. */
interface ParsedVerifier {
  iterations: number;
  salt: Uint8Array;
  digest: Uint8Array;
}

/**
 * Split a stored value into its parts, or return null when it is not a
 * well-formed `$s2$` value.
 *
 * Whether the iteration count is one this server accepts is a separate
 * question, answered by the caller.
 */
function parseVerifier(stored: string | null | undefined): ParsedVerifier | null {
  if (!stored || !stored.startsWith(SCHEME)) return null;

  const parts = stored.slice(SCHEME.length).split('$');
  if (parts.length !== 3) return null;

  const [iterationsRaw, saltRaw, digestRaw] = parts as [string, string, string];
  const iterations = Number(iterationsRaw);
  if (!Number.isInteger(iterations)) return null;

  const salt = fromBase64(saltRaw);
  const digest = fromBase64(digestRaw);
  if (!salt || salt.length !== SALT_LENGTH) return null;
  if (!digest || digest.length !== DIGEST_LENGTH) return null;

  return { iterations, salt, digest };
}

/**
 * Check a client's master password hash against a stored value.
 *
 * `stored` is null for an account that does not exist, an account with no
 * password on file, or a row whose value is not in the expected format. In
 * every one of those cases this runs one PBKDF2 against a fixed salt and
 * returns false, so the caller cannot tell those cases apart by timing, and
 * a malformed row fails rather than throwing.
 */
export async function verifyPasswordVerifier(
  clientHash: string,
  stored: string | null | undefined,
): Promise<boolean> {
  const parsed = parseVerifier(stored);

  if (!parsed || !ALLOWED_SERVER_PASSWORD_ITERATIONS.includes(parsed.iterations)) {
    await pbkdf2(clientHash, DUMMY_SALT, SERVER_PASSWORD_ITERATIONS);
    return false;
  }

  const digest = await pbkdf2(clientHash, parsed.salt, parsed.iterations);
  return constantTimeStringEqual(toBase64(digest), toBase64(parsed.digest));
}

/**
 * Whether a stored value was made with an iteration count other than the
 * current one, so a successful login can rewrite it.
 *
 * A value that is not in the expected format cannot be verified at all, so it
 * never reaches this point.
 */
export function needsRehash(stored: string | null | undefined): boolean {
  const parsed = parseVerifier(stored);
  return parsed !== null && parsed.iterations !== SERVER_PASSWORD_ITERATIONS;
}
