// A reference implementation of the master password hashing the tests use, so
// they generate the same values a real client would instead of trusting
// src/auth/password-verifier.ts to grade itself.
//
// The protocol is the Bitwarden one: the client stretches the master password
// with PBKDF2 into a master key, salted with the lowercased address, and then
// stretches that key once more with the password itself to get the hash it
// sends to the server. The server hashes that value again before storing it.
import { pbkdf2Sync } from 'node:crypto';

/** The master password hash a client sends for a given password and address. */
export function masterPasswordHash(masterPassword, email, kdfIterations = 600000, kdf = 0) {
  if (kdf !== 0) throw new Error(`unsupported kdf: ${kdf}`);
  const salt = email.trim().toLowerCase();
  const masterKey = pbkdf2Sync(masterPassword, salt, kdfIterations, 32, 'sha256');
  // The second pass is salted with the password itself and runs once.
  return pbkdf2Sync(masterKey, masterPassword, 1, 32, 'sha256').toString('base64');
}

/**
 * The value the server stores: the client's hash, hashed again with a random
 * salt, in the form `$s2$<iterations>$<base64 salt>$<base64 digest>`.
 *
 * This mirrors src/auth/password-verifier.ts, but written out here so the
 * tests check the server against an independent implementation.
 */
export function passwordVerifier(clientHash, iterations = 100000) {
  const salt = Buffer.from(pbkdf2Sync('test-salt', 'test-salt', 1, 32, 'sha256'));
  const digest = pbkdf2Sync(Buffer.from(clientHash, 'utf8'), salt, iterations, 32, 'sha256');
  return `$s2$${iterations}$${salt.toString('base64')}$${digest.toString('base64')}`;
}

/** The stored value for a master password and address. */
export function storedPassword(masterPassword, email, kdfIterations = 600000) {
  return passwordVerifier(masterPasswordHash(masterPassword, email, kdfIterations));
}
