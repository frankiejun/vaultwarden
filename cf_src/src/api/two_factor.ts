import { Hono } from 'hono';
import { Context } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, rateLimitMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { users, twofactor } from '../db/schema';
import { clearTwoFactorRememberByUser } from '../db/devices';
import {
  findTwoFactorByType,
  findTwoFactorMethods,
  TWO_FACTOR_TYPE_AUTHENTICATOR,
  TWO_FACTOR_TYPE_EMAIL,
  TWO_FACTOR_TYPE_EMAIL_VERIFICATION_CHALLENGE,
} from '../db/two-factor';
import { eq } from 'drizzle-orm';
import {
  createTwoFactorAuthToken,
  loadOrCreateRSAKeys,
  readTwoFactorAuthToken,
  twoFactorAuthIssuer,
} from '../auth/jwt';
import { generateSecret, isValidSecret, verifyTotp } from '../auth/totp';
import { checkValidPassword } from '../auth/user-password';
import { ensureRecoveryCode } from '../auth/recovery-code';
import { isMailEnabled, sendTwoFactorToken } from '../mail';
import {
  addEmailTokenAttempt,
  emailTokenMatches,
  generateEmailToken,
  newEmailTokenData,
  parseEmailTokenData,
  resetEmailToken,
  serializeEmailTokenData,
  setEmailToken,
} from '../auth/email-two-factor';

const twoFactor = new Hono<{ Bindings: Env; Variables: Variables }>();

// Every two-factor route acts on the authenticated user's own account, except
// the one a client calls while it is logging in, which has no session yet.
twoFactor.use('*', async (c, next) => {
  if (c.req.path.endsWith('/send-email-login')) {
    return rateLimitMiddleware('login')(c, next);
  }
  return authMiddleware()(c, next);
});

/** Upstream's TwoFactorType::Authenticator. */
const AUTHENTICATOR_TYPE = TWO_FACTOR_TYPE_AUTHENTICATOR;

/**
 * GET /two-factor
 *
 * The methods the user has set up. Internal types (the email verification
 * challenge, for one) are not methods the user can log in with, so they are
 * left out.
 */
twoFactor.get('/', async (c) => {
  const db = getDb(c.env);
  const rows = await findTwoFactorMethods(db, c.get('userId'));

  return c.json({
    data: rows.map((tf) => ({
      enabled: tf.enabled === 1,
      type: tf.type,
      object: 'twoFactorProvider',
    })),
    object: 'list',
    continuationToken: null,
  });
});

/**
 * POST /two-factor/get-authenticator
 *
 * Returns the existing secret when authenticator 2FA is already enabled, or
 * mints a new one along with a userVerificationToken that the client must
 * return when it confirms the setup.
 *
 * The master password is required, so a stolen session alone cannot read the
 * secret out of the account.
 */
twoFactor.post('/get-authenticator', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string; MasterPasswordHash?: string; otp?: string }>();
  const db = getDb(c.env);
  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (body.otp) {
    return c.json({ error: 'One-time password validation is not supported.' }, 400);
  }

  const submitted = body.masterPasswordHash ?? body.MasterPasswordHash;
  if (!submitted) {
    return c.json({ error: 'No validation provided' }, 400);
  }
  if (!await checkValidPassword(user, submitted)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const existing = await findTwoFactorByType(db, userId, AUTHENTICATOR_TYPE);

  const enabled = existing?.enabled === 1;
  const key = enabled ? existing!.data! : generateSecret();
  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const userVerificationToken = await createTwoFactorAuthToken(
    userId, { method: 'authenticator', key }, enabled, keyPair.privateKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );

  return c.json({
    authenticator: { enabled, key },
    userVerificationToken,
  });
});

/**
 * POST /two-factor/authenticator
 * PUT /two-factor/authenticator
 *
 * Upstream only persists the secret once the client proves it holds a valid
 * code for it, so a half-finished setup never reaches the database.
 */
async function enableAuthenticator(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const userId = c.get('userId');
  const body = await c.req.json<{ key?: string; token?: string | number; userVerificationToken?: string }>();
  const key = body.key;
  const token = body.token === undefined || body.token === null ? undefined : String(body.token);
  const userVerificationToken = body.userVerificationToken;

  if (!key || !isValidSecret(key)) {
    return c.json({ error: 'Invalid totp secret' }, 400);
  }
  if (!token || !userVerificationToken) {
    return c.json({ error: 'No validation provided' }, 400);
  }

  const db = getDb(c.env);
  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const claims = await readTwoFactorAuthToken(
    userVerificationToken, userId, { method: 'authenticator', key }, false, keyPair.publicKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );
  if (claims === null) {
    return c.json({ error: 'Invalid verification token' }, 400);
  }

  // The code must be valid right now, which also guards against enabling with
  // a token that was minted for a different secret.
  const now = Math.floor(Date.now() / 1000);
  const check = await verifyTotp(key, token, now);
  if (!check.valid) {
    return c.json({ error: 'Invalid TOTP code!' }, 400);
  }

  const existing = await findTwoFactorByType(db, userId, AUTHENTICATOR_TYPE);

  const nowMs = Math.floor(Date.now() / 1000);
  if (existing) {
    await db.update(twofactor)
      .set({ enabled: 1, data: key, lastUsed: check.timeStep!, updatedAt: nowMs })
      .where(eq(twofactor.uuid, existing.uuid))
      .run();
  } else {
    await db.insert(twofactor).values({
      uuid: crypto.randomUUID(),
      userId,
      name: 'Authenticator',
      type: AUTHENTICATOR_TYPE,
      enabled: 1,
      data: key,
      lastUsed: check.timeStep!,
      createdAt: nowMs,
      updatedAt: nowMs,
    }).run();
  }

  // A recovery code is made once, when the first second factor is enabled.
  await ensureRecoveryCode(db, userId);

  return c.json({ authenticator: { enabled: true, key } });
}

twoFactor.post('/authenticator', enableAuthenticator);
twoFactor.put('/authenticator', enableAuthenticator);

/**
 * DELETE /two-factor/authenticator
 *
 * The key must match what is stored, so a client cannot disable a factor it
 * cannot see.
 */
twoFactor.delete('/authenticator', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ key?: string; userVerificationToken?: string }>();

  const db = getDb(c.env);
  const existing = await findTwoFactorByType(db, userId, AUTHENTICATOR_TYPE);

  if (!existing) {
    return c.json({ error: 'No authenticator to disable' }, 400);
  }

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const claims = await readTwoFactorAuthToken(
    body.userVerificationToken ?? '', userId, { method: 'authenticator', key: body.key ?? '' }, true, keyPair.publicKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );
  if (claims === null) {
    return c.json({ error: 'Invalid verification token' }, 400);
  }
  if (existing.data !== body.key) {
    return c.json({ error: `TOTP key for user ${c.get('userEmail')} does not match recorded value, cannot deactivate` }, 400);
  }

  await db.delete(twofactor).where(eq(twofactor.uuid, existing.uuid)).run();

  // Removing a factor revokes every remembered device, as upstream's
  // check_2fa_state does, even when other factors remain.
  await clearTwoFactorRememberByUser(db, userId);

  return c.body(null, 200);
});

/**
 * POST /two-factor/get-recover
 *
 * The recovery code, for a client that has to show it to the user. The master
 * password is required, so a stolen session alone cannot read it.
 *
 * A user with no second factor has no recovery code either, and the code is
 * null then.
 */
twoFactor.post('/get-recover', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string; MasterPasswordHash?: string; otp?: string }>();
  const db = getDb(c.env);
  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (body.otp) {
    return c.json({ error: 'One-time password validation is not supported.' }, 400);
  }

  const submitted = body.masterPasswordHash ?? body.MasterPasswordHash;
  if (!submitted) {
    return c.json({ error: 'No validation provided' }, 400);
  }
  if (!await checkValidPassword(user, submitted)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  return c.json({
    code: user.totpRecover ?? null,
    object: 'twoFactorRecover',
  });
});

/**
 * POST /two-factor/get-email
 *
 * The address the codes go to, and a token the client returns when it sets the
 * method up. The master password is required.
 */
twoFactor.post('/get-email', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ masterPasswordHash?: string; MasterPasswordHash?: string; otp?: string }>();
  const db = getDb(c.env);
  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 404);
  }

  if (body.otp) {
    return c.json({ error: 'One-time password validation is not supported.' }, 400);
  }

  const submitted = body.masterPasswordHash ?? body.MasterPasswordHash;
  if (!submitted) {
    return c.json({ error: 'No validation provided' }, 400);
  }
  if (!await checkValidPassword(user, submitted)) {
    return c.json({ error: 'Invalid password' }, 400);
  }

  const existing = await findTwoFactorByType(db, userId, TWO_FACTOR_TYPE_EMAIL);
  const data = existing ? parseEmailTokenData(existing.data) : null;
  const enabled = data !== null;

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const userVerificationToken = await createTwoFactorAuthToken(
    userId, { method: 'email', emailAddress: data?.email ?? null }, enabled, keyPair.privateKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );

  return c.json({
    email: { enabled, email: data?.email ?? null },
    userVerificationToken,
  });
});

/**
 * POST /two-factor/send-email
 *
 * Sends a code to the address, to check that it exists and belongs to the
 * user. The method is not enabled by this: the code has to come back through
 * PUT /two-factor/email first.
 */
twoFactor.post('/send-email', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ email?: string; userVerificationToken?: string }>();
  const db = getDb(c.env);

  if (!isMailEnabled(c.env)) {
    return c.json({ error: 'Email 2FA is disabled' }, 400);
  }

  if (!body.email) {
    return c.json({ error: 'No email address has been submitted.' }, 400);
  }

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const claims = await readTwoFactorAuthToken(
    body.userVerificationToken ?? '', userId, { method: 'email', emailAddress: body.email }, false, keyPair.publicKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );
  if (claims === null) {
    return c.json({ error: 'Invalid verification token' }, 400);
  }

  // Any earlier attempt at this address is dropped, so only one code is ever
  // outstanding. Upstream drops the enabled method; the pending challenge is
  // dropped too, so a second request cannot leave two codes to be confirmed.
  for (const type of [TWO_FACTOR_TYPE_EMAIL, TWO_FACTOR_TYPE_EMAIL_VERIFICATION_CHALLENGE]) {
    const existing = await findTwoFactorByType(db, userId, type);
    if (existing) {
      await db.delete(twofactor).where(eq(twofactor.uuid, existing.uuid)).run();
    }
  }

  const token = generateEmailToken();
  const data = newEmailTokenData(body.email, token, Math.floor(Date.now() / 1000));

  // The record is kept under the challenge type, which is above the 1000
  // boundary, so it is not a method the user can log in with yet.
  await db.insert(twofactor).values({
    uuid: crypto.randomUUID(),
    userId,
    name: 'Email',
    type: TWO_FACTOR_TYPE_EMAIL_VERIFICATION_CHALLENGE,
    enabled: 1,
    data: serializeEmailTokenData(data),
    lastUsed: 0,
    createdAt: Math.floor(Date.now() / 1000),
    updatedAt: Math.floor(Date.now() / 1000),
  }).run();

  try {
    await sendTwoFactorToken(c.env, { email: data.email, token });
  } catch (error) {
    console.error(JSON.stringify({ event: 'two_factor_email_failed', error: String(error) }));
    return c.json({ error: 'Could not send 2FA email' }, 500);
  }

  return c.json({});
});

/**
 * PUT /two-factor/email
 *
 * Confirms the code that was sent, which enables the method.
 */
twoFactor.put('/email', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ email?: string; token?: string; userVerificationToken?: string }>();
  const db = getDb(c.env);

  if (!body.email) {
    return c.json({ error: 'No email address has been submitted.' }, 400);
  }

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const claims = await readTwoFactorAuthToken(
    body.userVerificationToken ?? '', userId, { method: 'email', emailAddress: body.email }, false, keyPair.publicKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );
  if (claims === null) {
    return c.json({ error: 'Invalid verification token' }, 400);
  }

  const challenge = await findTwoFactorByType(db, userId, TWO_FACTOR_TYPE_EMAIL_VERIFICATION_CHALLENGE);
  if (!challenge) {
    return c.json({ error: 'Two factor not found' }, 400);
  }

  const data = parseEmailTokenData(challenge.data);
  if (!data || !data.lastToken) {
    return c.json({ error: 'No token available' }, 400);
  }

  if (!emailTokenMatches(data.lastToken, body.token ?? '')) {
    return c.json({ error: 'Token is invalid' }, 400);
  }

  // The code has been used, so it cannot be presented a second time.
  const confirmed = resetEmailToken(data);
  await db.update(twofactor)
    .set({
      type: TWO_FACTOR_TYPE_EMAIL,
      enabled: 1,
      data: serializeEmailTokenData(confirmed),
      updatedAt: Math.floor(Date.now() / 1000),
    })
    .where(eq(twofactor.uuid, challenge.uuid))
    .run();

  // Enabling another method keeps the recovery code the user already has.
  await ensureRecoveryCode(db, userId);

  return c.json({});
});

/**
 * DELETE /two-factor/email
 *
 * The token has to name the address the method is using, so a client cannot
 * disable a method whose address it cannot see.
 */
twoFactor.delete('/email', async (c) => {
  const userId = c.get('userId');
  const body = await c.req.json<{ userVerificationToken?: string }>();
  const db = getDb(c.env);

  const existing = await findTwoFactorByType(db, userId, TWO_FACTOR_TYPE_EMAIL);
  if (!existing) {
    return c.json({ error: 'No twofactor email registered' }, 400);
  }

  const data = parseEmailTokenData(existing.data);
  if (!data) {
    return c.json({ error: 'No twofactor email registered' }, 400);
  }

  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const claims = await readTwoFactorAuthToken(
    body.userVerificationToken ?? '', userId, { method: 'email', emailAddress: data.email }, true, keyPair.publicKey, twoFactorAuthIssuer(c.env.DOMAIN)
  );
  if (claims === null) {
    return c.json({ error: 'Invalid verification token' }, 400);
  }

  await db.delete(twofactor).where(eq(twofactor.uuid, existing.uuid)).run();

  // Removing a factor revokes every remembered device, as upstream's
  // check_2fa_state does, even when other factors remain.
  await clearTwoFactorRememberByUser(db, userId);

  return c.body(null, 200);
});

/**
 * POST /two-factor/send-email-login
 *
 * A client that is logging in and picked the email method calls this to have
 * a code sent. No session is needed yet: the address and the master password
 * hash are what identify the user.
 */
twoFactor.post('/send-email-login', async (c) => {
  const body = await c.req.json<{
    email?: string;
    masterPasswordHash?: string;
    MasterPasswordHash?: string;
    deviceIdentifier?: string;
    authRequestId?: string;
  }>();
  const db = getDb(c.env);

  if (!isMailEnabled(c.env)) {
    return c.json({ error: 'Email 2FA is disabled' }, 400);
  }

  if (body.authRequestId) {
    return c.json({ error: 'Auth request login is not supported.' }, 400);
  }
  if (!body.email) {
    return c.json({ error: 'No device identifier has been submitted.' }, 400);
  }
  if (!body.deviceIdentifier) {
    return c.json({ error: 'No device identifier has been submitted.' }, 400);
  }

  const submitted = body.masterPasswordHash ?? body.MasterPasswordHash;
  if (!submitted) {
    return c.json({ error: 'No password hash has been submitted.' }, 400);
  }

  const user = await db.select().from(users).where(eq(users.email, body.email.toLowerCase().trim())).get();

  // The same work is done whether the account exists or not, so the time the
  // request takes says nothing about which addresses are registered.
  const passwordValid = await checkValidPassword(user, submitted);
  if (!user || !passwordValid) {
    return c.json({ error: 'Username or password is incorrect. Try again' }, 400);
  }

  const existing = await findTwoFactorByType(db, user.id, TWO_FACTOR_TYPE_EMAIL);
  if (!existing) {
    return c.json({ error: 'Two factor not found' }, 400);
  }

  const data = parseEmailTokenData(existing.data);
  if (!data) {
    return c.json({ error: 'Two factor not found' }, 400);
  }

  const token = generateEmailToken();
  const updated = setEmailToken(data, token, Math.floor(Date.now() / 1000));
  await db.update(twofactor)
    .set({ data: serializeEmailTokenData(updated), updatedAt: Math.floor(Date.now() / 1000) })
    .where(eq(twofactor.uuid, existing.uuid))
    .run();

  try {
    await sendTwoFactorToken(c.env, { email: data.email, token });
  } catch (error) {
    console.error(JSON.stringify({ event: 'two_factor_email_failed', error: String(error) }));
    return c.json({ error: 'Could not send 2FA email' }, 500);
  }

  return c.json({});
});

export default twoFactor;
