/**
 * GET /api/sync, the response the official clients load the whole vault from.
 *
 * Upstream's handler (src/api/core/ciphers.rs:127) returns the profile, the
 * items, folders, collections, policies, sends, domains and the decryption
 * options in one object. Everything the response needs for the user's whole
 * vault is loaded once: the item context (folders, favorites, archives,
 * collections, permissions), the collections, the policies and the profile's
 * organizations all come from batch queries, so the number of queries does
 * not grow with the size of the vault.
 */
import type { Database } from '../db';
import { collections, users } from '../db/schema';
import { addCipherContext, CipherContext, serializeCipher } from './cipher-serialize';
import {
  UserAccess,
  collectionFlags,
  findVisibleCiphers,
  findVisibleCollections,
} from './cipher-access';
import { serializeProfile } from './profile-serialize';
import { findFolders, findPolicies, findSends, serializeFolder, serializePolicy, serializeSend } from './list-serialize';
import { equivalentDomainsResponse, type GlobalDomain } from './domains';

/** The client version from which the clients understand SSH key items. */
const SSH_KEY_CLIENT_VERSION: [number, number, number] = [2024, 12, 0];

/**
 * Parse a client version such as "2024.12.1" into its three numbers. A
 * version that cannot be read is null, which upstream treats as "no version
 * given" and with it as too old for newer item types.
 */
export function parseClientVersion(raw: string | null): [number, number, number] | null {
  if (!raw) return null;
  const match = raw.trim().match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

/** Whether the client version is at least the given version. */
function versionAtLeast(version: [number, number, number] | null, minimum: [number, number, number]): boolean {
  if (!version) return false;
  for (let i = 0; i < 3; i++) {
    if (version[i]! > minimum[i]!) return true;
    if (version[i]! < minimum[i]!) return false;
  }
  return true;
}

/**
 * The decryption options of the sync response.
 *
 * Very similar to the `userDecryptionOptions` sent when logging in, except for
 * the casing: this one uses lower camel case for every field. Upstream
 * (ciphers.rs:180) also omits fields it has no value for, rather than sending
 * null, so `userKeyId`, `v2UpgradeToken` and `webAuthnPrfOptions` are left out
 * entirely: cf_src has no v2 user keys and no WebAuthn.
 */
function userDecryption(user: typeof users.$inferSelect): Record<string, unknown> {
  const hasMasterPassword = Boolean(user.passwordHash);
  const masterPasswordUnlock = hasMasterPassword
    ? {
      kdf: {
        kdfType: user.clientKdfType,
        iterations: user.clientKdfIter,
        memory: user.clientKdfMemory,
        parallelism: user.clientKdfParallelism,
      },
      // Named inconsistently in the clients, which read both keys.
      masterKeyEncryptedUserKey: user.akey,
      masterKeyWrappedUserKey: user.akey,
      // Upstream's GetMasterPasswordSalt: the normalized email.
      salt: (user.email ?? '').trim().toLowerCase(),
      containedKeyId: null,
    }
    : null;

  return {
    masterPasswordUnlock,
  };
}

/** The `id` of a collection as a collectionDetails object carries it. */
function collectionObject(collection: typeof collections.$inferSelect): Record<string, unknown> {
  return {
    externalId: collection.externalId,
    id: collection.id,
    organizationId: collection.orgId,
    name: collection.name,
    type: 0,
    defaultUserCollectionEmail: null,
    object: 'collection',
  };
}

/**
 * One collection the user can see, with what they may do with it
 * (src/db/models/collection.rs:131).
 */
function serializeCollectionDetails(
  collection: typeof collections.$inferSelect,
  access: UserAccess,
): Record<string, unknown> {
  const flags = collectionFlags(collection.orgId, collection.id, access);
  return {
    ...collectionObject(collection),
    object: 'collectionDetails',
    readOnly: flags.readOnly,
    hidePasswords: flags.hidePasswords,
    manage: flags.manage,
  };
}

/**
 * Build the sync response for a user.
 *
 * `clientVersion` decides which item types the response may hold: the clients
 * before 2024.12.0 do not know SSH keys, so those items are filtered out for
 * them, exactly as upstream does.
 */
export async function buildSyncResponse(
  db: Database,
  user: typeof users.$inferSelect,
  access: UserAccess,
  mailEnabled: boolean,
  globalDomains: GlobalDomain[],
  clientVersion: [number, number, number] | null,
  excludeDomains: boolean,
): Promise<Record<string, unknown>> {
  const profile = await serializeProfile(db, user, access, mailEnabled);

  // The user's whole vault, and what the response needs about each item.
  const visible = await findVisibleCiphers(db, user.id);
  const showSshKeys = versionAtLeast(clientVersion, SSH_KEY_CLIENT_VERSION);
  const cipherRows = showSshKeys ? visible : visible.filter((cipher) => cipher.type !== 5);

  const context: CipherContext = {
    folders: new Map(),
    favorites: new Set(),
    archived: new Map(),
    collections: new Map(),
    permissions: new Map(),
    attachments: new Map(),
  };
  await addCipherContext(db, user.id, cipherRows, context, access);

  const collectionRows = await findVisibleCollections(db, user.id);
  const folderRows = await findFolders(db, user.id);
  const sendRows = await findSends(db, user.id);
  const policyRows = await findPolicies(db, user.id, true);
  const newPolicyRows = await findPolicies(db, user.id, false);

  return {
    profile,
    folders: folderRows.map(serializeFolder),
    collections: collectionRows.map((collection) => serializeCollectionDetails(collection, access)),
    policies: policyRows.map(serializePolicy),
    policiesNew: newPolicyRows.map(serializePolicy),
    ciphers: cipherRows.map((cipher) => serializeCipher(cipher, context)),
    domains: excludeDomains ? null : equivalentDomainsResponse(user, globalDomains, true),
    sends: sendRows.map(serializeSend),
    userDecryption: userDecryption(user),
    object: 'sync',
  };
}
