import { Hono } from 'hono';
import type { Context } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, rateLimitMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { users, devices } from '../db/schema';
import { clearTwoFactorRememberByUser } from '../db/devices';
import { deleteUser, deleteUserFiles, isLastOwner } from '../db/users';
import { and, eq, sql } from 'drizzle-orm';
import { orgPolicies, usersOrganizations } from '../db/schema';
import { loadOrCreateRSAKeys, verifyJWT } from '../auth/jwt';
import { formatDateMicros } from '../util';
import { notifyUser, timestamp } from './notifications';
import { sendPasswordHint, sendVerifyEmail, sendChangeEmail, verifyEmailIssuer } from '../mail';
import { checkValidPassword, setUserPassword } from '../auth/user-password';
import { KDF_TYPE_ARGON2ID, KDF_TYPE_PBKDF2, preloginKdfSettings, preloginResponse } from '../auth/prelogin';
import { loadUserAccess } from './cipher-access';
import { serializeProfile } from './profile-serialize';
import { isMailEnabled } from '../mail';

const accounts = new Hono<{ Bindings: Env; Variables: Variables }>();

/**
 * The lowest PBKDF2 iteration count a client may ask for, matching upstream's
 * CONFIG.client_kdf_iter default.
 */
const MIN_CLIENT_KDF_ITERATIONS = 600000;

/** How long a pending email change stays valid. */
const EMAIL_CHANGE_TTL_SECONDS = 15 * 60;

/** Where a pending email change is kept. */
function emailChangeKey(userId: string): string {
  return `email_change:${userId}`;
}

/** A six digit code, as upstream's generate_email_token produces. */
function generateEmailToken(): string {
  const digits = '0123456789';
  const random = crypto.getRandomValues(new Uint8Array(6));
  let token = '';
  for (const byte of random) token += digits[byte % 10];
  return token;
}

/** The pending email change for a user, if there is one. */
async function readEmailChange(
  kv: KVNamespace,
  userId: string,
): Promise<{ email: string; token: string } | null> {
  const raw = await kv.get(emailChangeKey(userId));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as { email?: unknown; token?: unknown };
    if (typeof parsed.email !== 'string' || typeof parsed.token !== 'string') return null;
    return { email: parsed.email, token: parsed.token };
  } catch {
    return null;
  }
}

accounts.use('*', async (c, next) => {
  // Three routes are reachable without a session: a verification link arrives in
  // a mailbox rather than a session, a password hint is for users who cannot
  // log in, and prelogin asks which KDF to use before the client can log in
  // at all. Upstream rate-limits the first two as unauthenticated requests.
  if (c.req.path.endsWith('/verify-email-token') || c.req.path.endsWith('/password-hint')) {
    return rateLimitMiddleware('unauthenticated')(c, next);
  }
  if (c.req.path.endsWith('/prelogin')) {
    return next();
  }
  return authMiddleware()(c, next);
});

/**
 * GET /api/accounts/profile
 *
 * The same profile sync returns, from the one serializer
 * (upstream's User::to_json).
 */
accounts.get('/profile', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  const access = await loadUserAccess(db, userId);
  return c.json(await serializeProfile(db, user, access, isMailEnabled(c.env)));
});

/**
 * PUT /api/accounts/profile
 */
accounts.put('/profile', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ name?: string; masterPasswordHint?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  await db.update(users)
    .set({
      name: body.name,
      masterPasswordHint: body.masterPasswordHint,
      updatedAt: now,
    })
    .where(eq(users.id, userId))
    .run();

  return c.json({});
});

/**
 * GET /api/accounts/keys
 *
 * Upstream answers 404 when the account has no key pair yet, which the SDK
 * reads as "keys not generated" (src/api/core/accounts.rs:896). The keys are
 * lower camel case, like the rest of the non-organization API.
 */
accounts.get('/keys', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const user = await db.select({
    publicKey: users.publicKey,
    privateKey: users.privateKey,
    akey: users.akey,
  }).from(users).where(eq(users.id, userId)).get();

  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  if (!user.privateKey || !user.publicKey) {
    return c.json({ error: 'User has no key pair' }, 404);
  }

  return c.json({
    key: user.akey ? user.akey : null,
    publicKey: user.publicKey,
    privateKey: user.privateKey,
    object: 'keys',
  });
});

/**
 * POST /api/accounts/keys - store the key pair a client generated
 *
 * Upstream refuses to replace keys that already exist
 * (src/api/core/accounts.rs:927): the only way to change them is a rotation.
 */
accounts.post('/keys', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    encKey?: string;
    key?: string;
    privateKey?: string;
    publicKey?: string;
    encryptedPrivateKey?: string;
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const user = await db.select({
    privateKey: users.privateKey,
    publicKey: users.publicKey,
  }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  if (user.privateKey || user.publicKey) {
    return c.json({ error: 'User has existing keypair' }, 400);
  }

  await db.update(users)
    .set({
      akey: body.encKey ?? body.key,
      privateKey: body.privateKey ?? body.encryptedPrivateKey,
      publicKey: body.publicKey,
      updatedAt: now,
    })
    .where(eq(users.id, userId))
    .run();

  return c.json({});
});

/**
 * GET /api/accounts/revision-date - the account's revision date, in milliseconds
 *
 * Clients poll this to learn whether anything about the account changed.
 */
accounts.get('/revision-date', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const user = await db.select({ updatedAt: users.updatedAt }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  return c.json((user.updatedAt ?? 0) * 1000);
});

/**
 * POST /api/accounts/verify-password - confirm the master password
 *
 * The client uses this before a sensitive action that does not carry the
 * password itself. Upstream answers with the master password policy.
 */
accounts.post('/verify-password', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string }>();
  const db = getDb(c.env);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  return c.json(await masterPasswordPolicy(c, userId));
});

/**
 * POST /api/accounts/api-key and POST /api/accounts/rotate-api-key
 *
 * The API key is shown as it is the first time and on a rotation; it is not a
 * hash, which is why upstream treats both verbs as "show me my key".
 */
async function apiKeyResponse(c: Context<{ Bindings: Env; Variables: Variables }>, rotate: boolean) {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  let apiKey = user.apiKey;
  if (rotate || !apiKey) {
    apiKey = generateApiKey();
    await db.update(users).set({ apiKey, apiKeyTimestamp: now, updatedAt: now }).where(eq(users.id, userId)).run();
  }

  return c.json({
    apiKey,
    revisionDate: formatDateMicros(now),
    object: 'apiKey',
  });
}

/** The master password policy across the user's organizations, as upstream builds it. */
async function masterPasswordPolicy(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  userId: string,
): Promise<Record<string, unknown>> {
  const db = getDb(c.env);
  // Upstream merges the MasterPassword policy of every accepted or confirmed
  // membership (src/api/mod.rs:100). The org policy table exists here, so this
  // reads it rather than always answering with an empty object.
  const rows = await db.select({ data: orgPolicies.data })
    .from(orgPolicies)
    .innerJoin(usersOrganizations, and(
      eq(usersOrganizations.organizationId, orgPolicies.orgId),
      eq(usersOrganizations.userId, userId),
      sql`${usersOrganizations.status} >= 1`,
    ))
    .where(and(eq(orgPolicies.atype, 1), eq(orgPolicies.enabled, 1)))
    .all();

  const policy: Record<string, unknown> = {};
  for (const row of rows) {
    if (!row.data) continue;
    try {
      const parsed = JSON.parse(row.data) as Record<string, unknown>;
      for (const [key, value] of Object.entries(parsed)) {
        if (typeof value === 'number') {
          policy[key] = Math.max(Number(policy[key] ?? 0), value);
        } else if (typeof value === 'boolean') {
          policy[key] = Boolean(policy[key]) || value;
        }
      }
    } catch {
      // A policy row that is not JSON is ignored, as upstream's from_str does.
    }
  }
  // Upstream keeps this one key in PascalCase (src/api/mod.rs:130).
  policy.Object = 'masterPasswordPolicy';
  return policy;
}

/** A 30-character alphanumeric API key, as upstream's `generate_api_key`. */
function generateApiKey(): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const bytes = crypto.getRandomValues(new Uint8Array(30));
  let key = '';
  for (const byte of bytes) key += alphabet[byte % alphabet.length];
  return key;
}

accounts.post('/api-key', (c) => apiKeyResponse(c, false));
accounts.post('/rotate-api-key', (c) => apiKeyResponse(c, true));

/**
 * PUT /api/accounts/avatar - set the profile avatar color
 */
accounts.put('/avatar', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ avatarColor?: string | null }>();
  const db = getDb(c.env);

  const color = body.avatarColor ?? null;
  // Upstream accepts only the 7-character HTML hex form
  // (src/api/core/accounts.rs:853).
  if (color !== null && color.length !== 7) {
    return c.json({ error: 'The field AvatarColor must be a HTML/Hex color code with a length of 7 characters' }, 400);
  }

  await db.update(users).set({ avatarColor: color, updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(users.id, userId)).run();

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  return c.json(await serializeProfile(db, user, await loadUserAccess(db, userId), isMailEnabled(c.env)));
});

/**
 * POST /api/accounts/security-stamp - rotate the stamp and sign every device out
 *
 * Upstream resets the stamp, deletes the devices and tells the clients to log
 * out (src/api/core/accounts.rs:1891).
 */
accounts.post('/security-stamp', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string }>();
  const db = getDb(c.env);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }
  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const updatedAt = Math.floor(Date.now() / 1000);
  await db.batch([
    db.update(users)
      .set({ securityStamp: crypto.randomUUID(), updatedAt })
      .where(eq(users.id, userId)),
    db.delete(devices).where(eq(devices.userId, userId)),
  ]);
  await notifyUser(c.env, userId, {
    Type: 11, // LogOut
    Payload: { UserId: userId, Date: timestamp(updatedAt) },
  });

  return c.json({});
});

/**
 * POST /api/accounts/password
 *
 * The old password hash is required (upstream's `masterPasswordHash`), and
 * the new one comes as `newMasterPasswordHash`. The new hash is the one the
 * client derived with its new master password, so the client also sends the
 * user key encrypted under that password, in `key`.
 */
accounts.post('/password', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    masterPasswordHash?: string;
    oldMasterPasswordHash?: string;
    newMasterPasswordHash?: string;
    masterPasswordHint?: string;
    key?: string;
    keys?: { encrypted_private_key: string };
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const securityStamp = crypto.randomUUID();

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  // Upstream rejects a wrong password before touching anything.
  const oldHash = body.masterPasswordHash ?? body.oldMasterPasswordHash;
  if (!await checkValidPassword(user, oldHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const newHash = body.newMasterPasswordHash;
  if (!newHash) {
    return c.json({ error: 'Invalid request!' }, 400);
  }

  await setUserPassword(db, userId, newHash, {
    key: body.key ?? body.keys?.encrypted_private_key,
    masterPasswordHint: body.masterPasswordHint,
    updatedAt: now,
  });

  // A new master password invalidates the old one's sessions, so the security
  // stamp moves and every device refresh token is rotated.
  await db.update(users)
    .set({ securityStamp: securityStamp })
    .where(eq(users.id, userId))
    .run();

  // Rotate all device refresh tokens. Upstream reaches the same place through
  // set_password -> reset_security_stamp -> rotate_refresh_tokens_by_user, which
  // also drops every device's remember token: a remembered device must not keep
  // skipping the second factor after the master password changes.
  await db.update(devices)
    .set({
      refreshToken: crypto.randomUUID(),
      updatedAt: now,
    })
    .where(eq(devices.userId, userId))
    .run();
  await clearTwoFactorRememberByUser(db, userId);

  return c.json({});
});

/**
 * POST /api/accounts/kdf
 *
 * The client is changing how it derives the master key, so it sends the
 * current master password hash in `masterPasswordHash` and the new one in
 * `newMasterPasswordHash`. The new KDF parameters travel in `kdf`.
 */
accounts.post('/kdf', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    masterPasswordHash?: string;
    newMasterPasswordHash?: string;
    key?: string;
    kdf?: number;
    kdfIterations?: number;
    kdfMemory?: number;
    kdfParallelism?: number;
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const securityStamp = crypto.randomUUID();

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  if (!body.newMasterPasswordHash) {
    return c.json({ error: 'Invalid request!' }, 400);
  }

  const kdf = body.kdf ?? 0;
  const iterations = body.kdfIterations ?? 0;
  const memory = body.kdfMemory ?? null;
  const parallelism = body.kdfParallelism ?? null;

  // Upstream's set_kdf_data range checks (src/api/core/accounts.rs:1049).
  if (kdf === KDF_TYPE_PBKDF2 && iterations < MIN_CLIENT_KDF_ITERATIONS) {
    return c.json({ error: `PBKDF2 KDF iterations must be at least ${MIN_CLIENT_KDF_ITERATIONS}.` }, 400);
  }

  if (kdf === KDF_TYPE_ARGON2ID) {
    if (iterations < 1) {
      return c.json({ error: 'Argon2 KDF iterations must be at least 1.' }, 400);
    }
    if (memory === null) {
      return c.json({ error: 'Argon2 memory parameter is required.' }, 400);
    }
    if (memory < 15 || memory > 1024) {
      return c.json({ error: 'Argon2 memory must be between 15 MB and 1024 MB.' }, 400);
    }
    if (parallelism === null) {
      return c.json({ error: 'Argon2 parallelism parameter is required.' }, 400);
    }
    if (parallelism < 1 || parallelism > 16) {
      return c.json({ error: 'Argon2 parallelism must be between 1 and 16.' }, 400);
    }
  }

  await setUserPassword(db, userId, body.newMasterPasswordHash, {
    key: body.key,
    updatedAt: now,
  });

  await db.update(users)
    .set({
      clientKdfType: kdf,
      clientKdfIter: iterations,
      clientKdfMemory: kdf === KDF_TYPE_ARGON2ID ? memory : null,
      clientKdfParallelism: kdf === KDF_TYPE_ARGON2ID ? parallelism : null,
      securityStamp: securityStamp,
      lastPasswordChange: now,
    })
    .where(eq(users.id, userId))
    .run();

  await db.update(devices)
    .set({ refreshToken: crypto.randomUUID(), updatedAt: now })
    .where(eq(devices.userId, userId))
    .run();
  await clearTwoFactorRememberByUser(db, userId);

  return c.json({});
});

/**
 * POST /api/accounts/email-token
 *
 * The first half of an email change: the master password is checked, then a
 * code is mailed to the *new* address. Whoever controls that address has to
 * type the code back before the change goes through, so the current address
 * is never given up on the strength of the old password alone.
 *
 * Upstream keeps the pending address and the code on the user row
 * (src/db/models/user.rs:42). Here they live in KV with a short expiry,
 * which keeps the users table as it is.
 */
accounts.post('/email-token', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string; newEmail?: string }>();
  const db = getDb(c.env);

  const newEmail = body.newEmail?.toLowerCase().trim();
  if (!newEmail) {
    return c.json({ error: 'Invalid request!' }, 400);
  }

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const existing = await db.select({ id: users.id }).from(users).where(eq(users.email, newEmail)).get();
  if (existing) {
    return c.json({ error: 'Email already in use' }, 400);
  }

  const token = generateEmailToken();
  await c.env.KV.put(emailChangeKey(userId), JSON.stringify({ email: newEmail, token }), {
    expirationTtl: EMAIL_CHANGE_TTL_SECONDS,
  });

  try {
    await sendChangeEmail(c.env, { email: newEmail, token });
  } catch (error) {
    // Upstream logs the failure and lets the request succeed, so the user can
    // ask for another code.
    console.error('Error sending change email:', error);
  }

  return c.json({});
});

/**
 * POST /api/accounts/email
 *
 * The second half of an email change: the code that was mailed to the new
 * address comes back with the new master password hash, which was derived
 * with the new address as its salt.
 */
accounts.post('/email', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    masterPasswordHash?: string;
    newMasterPasswordHash?: string;
    newEmail?: string;
    token?: string;
    key?: string;
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (!await checkValidPassword(user, body.masterPasswordHash)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const pending = await readEmailChange(c.env.KV, userId);
  if (!pending) {
    return c.json({ error: 'No email change pending' }, 400);
  }

  const newEmail = body.newEmail?.toLowerCase().trim();
  if (newEmail !== pending.email) {
    return c.json({ error: 'Email change mismatch' }, 400);
  }

  if (String(body.token ?? '') !== pending.token) {
    return c.json({ error: 'Token mismatch' }, 400);
  }

  const existing = await db.select({ id: users.id }).from(users).where(eq(users.email, newEmail!)).get();
  if (existing) {
    return c.json({ error: 'Email already in use' }, 400);
  }

  // The master key is salted with the address, so the client sends a hash
  // derived with the new address and the user key encrypted under it.
  if (body.newMasterPasswordHash) {
    await setUserPassword(db, userId, body.newMasterPasswordHash, { key: body.key, updatedAt: now });
  }

  await db.update(users)
    .set({
      email: newEmail,
      emailVerifiedAt: now,
      securityStamp: crypto.randomUUID(),
      updatedAt: now,
    })
    .where(eq(users.id, userId))
    .run();

  await c.env.KV.delete(emailChangeKey(userId));

  return c.json({});
});

/**
 * POST /api/accounts/verify-email
 *
 * Upstream splits verification in two: this endpoint only sends the mail, and
 * /verify-email-token consumes the token it carried. A delivery failure is
 * logged rather than raised, so the caller can retry.
 */
accounts.post('/verify-email', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);
  const user = await db.select({ email: users.email }).from(users).where(eq(users.id, userId)).get();

  if (user?.email) {
    try {
      await sendVerifyEmail(c.env, { email: user.email, userId });
    } catch (error) {
      console.error('Error sending email verification email:', error);
    }
  }

  return c.json({});
});

/**
 * POST /api/accounts/verify-email-token
 *
 * Upstream's route is `/accounts/verify-email-token`. cf_src previously had a
 * single endpoint that accepted no token and marked the address verified
 * outright.
 */
accounts.post('/verify-email-token', async (c) => {
  const body = await c.req.json<{ userId?: string; token?: string }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);

  const user = body.userId
    ? await db.select().from(users).where(eq(users.id, body.userId)).get()
    : undefined;
  if (!user) {
    return c.json({ error: "User doesn't exist" }, 400);
  }

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  try {
    const claims = await verifyJWT(body.token ?? '', keyPair.publicKey, verifyEmailIssuer(c.env.DOMAIN));
    if (claims.sub !== user.id) {
      return c.json({ error: 'Invalid claim' }, 400);
    }
  } catch {
    return c.json({ error: 'Invalid claim' }, 400);
  }

  await db.update(users)
    .set({
      emailVerified: 1,
      emailVerifiedAt: now,
      updatedAt: now,
    })
    .where(eq(users.id, user.id))
    .run();

  return c.json({});
});

/**
 * POST /api/accounts/delete
 * DELETE /api/accounts
 *
 * The master password is required (upstream's `PasswordOrOtpData`, which also
 * accepts a one-time password; that path is not implemented here).
 *
 * The account is removed for good, along with everything that belongs to it,
 * as upstream does (src/db/models/user.rs:509).
 */
async function deleteAccount(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string; MasterPasswordHash?: string; otp?: string }>();
  const db = getDb(c.env);

  if (body.otp) {
    return c.json({ error: 'One-time password validation is not supported.' }, 400);
  }

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  const submitted = body.masterPasswordHash ?? body.MasterPasswordHash;
  if (!submitted) {
    return c.json({ error: 'No validation provided' }, 400);
  }

  if (!await checkValidPassword(user, submitted)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  // An organization would be left without an owner.
  if (await isLastOwner(db, userId)) {
    return c.json({ error: "Can't delete last owner" }, 400);
  }

  // The files first, while their rows still say where they are.
  await deleteUserFiles(c.env, db, userId);
  await deleteUser(db, userId);

  return c.json({});
}

accounts.post('/delete', deleteAccount);
// Upstream's path for the same thing is DELETE /accounts (src/api/core/accounts.rs:2151).
accounts.delete('', deleteAccount);

/**
 * POST /api/accounts/password-hint
 */
accounts.post('/password-hint', async (c) => {
  const body = await c.req.json<{ email?: string }>();
  const db = getDb(c.env);

  // Always return success to prevent user enumeration
  const normalizedEmail = body.email?.toLowerCase().trim();
  if (normalizedEmail) {
    const user = await db.select({ id: users.id, masterPasswordHint: users.masterPasswordHint })
      .from(users)
      .where(eq(users.email, normalizedEmail))
      .get();

    if (user && user.masterPasswordHint) {
      // Upstream sends a different mail depending on whether a hint is on file,
      // but replies 200 either way so the endpoint cannot be used to test
      // whether an address is registered. A delivery failure is swallowed for
      // the same reason: reporting it would confirm the account exists.
      try {
        await sendPasswordHint(c.env, { email: normalizedEmail, hint: user.masterPasswordHint });
      } catch (error) {
        console.error('Failed to send the master password hint:', error);
      }
    }
  }

  // Add random delay to prevent timing attacks
  await new Promise(resolve => setTimeout(resolve, Math.random() * 200 + 100));

  return c.json({});
});

/**
 * GET /api/accounts/known-devices
 */
accounts.get('/known-devices', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const userDevices = await db.select({
    id: devices.id,
    identifier: devices.identifier,
    name: devices.name,
    type: devices.type,
    createdAt: devices.createdAt,
    updatedAt: devices.updatedAt,
  }).from(devices).where(eq(devices.userId, userId)).all();

  return c.json(userDevices.map(d => ({
    Id: d.id,
    Identifier: d.identifier,
    Name: d.name,
    Type: d.type,
    CreationDate: d.createdAt ? new Date(d.createdAt * 1000).toISOString() : null,
    RevisionDate: d.updatedAt ? new Date(d.updatedAt * 1000).toISOString() : null,
  })));
});

/**
 * GET /api/accounts/device - the device the caller is signed in on
 *
 * The users' device list lives at GET /api/devices. Upstream has no such
 * route; this one answers the same lower-camel shape as a single device, and
 * is kept because some clients still call it.
 */
accounts.get('/device', async (c) => {
  const userId = c.get('userId');
  const deviceId = c.get('deviceId') || '';
  const db = getDb(c.env);

  const device = await db.select().from(devices)
    .where(and(eq(devices.id, deviceId), eq(devices.userId, userId)))
    .get();

  if (!device) {
    return c.json({ error: 'Device not found' }, 404);
  }

  return c.json({
    id: device.id,
    name: device.name,
    type: device.type,
    identifier: device.id,
    creationDate: formatDateMicros(device.createdAt),
    isTrusted: false,
    object: 'device',
  });
});

/**
 * GET /api/accounts/prelogin (duplicate for some clients)
 */
accounts.get('/prelogin', async (c) => {
  const email = c.req.query('email') ?? '';
  const db = getDb(c.env);
  const settings = await preloginKdfSettings(db, c.env.KV, email);

  return c.json(preloginResponse(settings));
});

/**
 * POST /api/accounts/rotatekey
 *
 * The master password is required (upstream's `oldMasterKeyAuthenticationHash`).
 * The actual key rotation is not implemented: the user key is re-encrypted by
 * the client and stored through /api/accounts/keys.
 */
accounts.post('/rotatekey', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{
    masterPasswordHash?: string;
    oldMasterKeyAuthenticationHash?: string;
    secretKey?: string;
  }>();
  const db = getDb(c.env);
  const now = Math.floor(Date.now() / 1000);
  const securityStamp = crypto.randomUUID();

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  const submitted = body.masterPasswordHash ?? body.oldMasterKeyAuthenticationHash;
  if (!await checkValidPassword(user, submitted)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  // TODO: Actually rotate all encryption keys. Upstream re-encrypts every
  // item with the new user key, which needs the key material the client
  // sends and is not implemented here.
  await db.update(users)
    .set({
      securityStamp: securityStamp,
      rotatedAt: now,
      updatedAt: now,
    })
    .where(eq(users.id, userId))
    .run();

  return c.json({});
});

export default accounts;
