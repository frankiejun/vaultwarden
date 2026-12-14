import { Hono } from 'hono';
import type { Context } from 'hono';
import { Env, Variables } from '../env';
import { getDb } from '../db';
import { users, devices, twofactor, organizationApiKey, invitations, sends } from '../db/schema';
import { eq, and } from 'drizzle-orm';
import { createSendAccessToken, SEND_DOWNLOAD_EXPIRY_SECONDS } from '../auth/file-tokens';
import { sendAccessible } from './send-files';
import {
  createTokenPair,
  loadOrCreateRSAKeys,
  ISSUERS,
  REFRESH_TOKEN_EXPIRY_DESKTOP,
  REFRESH_TOKEN_EXPIRY_MOBILE,
  signJWT,
  verifyJWT,
  createTwoFactorRememberToken,
  twoFactorRememberIssuer,
  verifyTwoFactorRememberToken,
  TWO_FACTOR_REMEMBER_DAYS,
} from '../auth/jwt';
import { rateLimitMiddleware } from '../auth/guards';
import { verifyTotp } from '../auth/totp';
import { constantTimeStringEqual, getClientIp, upcaseFirst } from '../util';
import { isMailEnabled, sendNewDeviceLoggedIn, sendRecoverTwoFactor, sendRegisterVerifyEmail } from '../mail';
import { deviceTypeName } from '../device-types';
import { requireDeviceEmail } from '../config';
import { signupsAllowed } from './meta';
import { createPasswordVerifier, SERVER_PASSWORD_ITERATIONS } from '../auth/password-verifier';
import { checkValidPassword, passwordNeedsRehash, setUserPassword } from '../auth/user-password';
import { preloginKdfSettings, preloginResponse } from '../auth/prelogin';
import { registerVerifyIssuer } from '../auth/jwt';
import { userDecryptionOptions, accountKeys } from './identity-keys';
import {
  findTwoFactorByType,
  findTwoFactorMethods,
  removeAllTwoFactor,
  usableTwoFactorProviders,
  TWO_FACTOR_TYPE_AUTHENTICATOR,
  TWO_FACTOR_TYPE_EMAIL,
  TWO_FACTOR_TYPE_RECOVERY_CODE,
} from '../db/two-factor';
import {
  checkValidRecoveryCode,
  normalizeRecoveryCode,
} from '../auth/recovery-code';
import {
  addEmailTokenAttempt,
  emailTokenMatches,
  EMAIL_TOKEN_ATTEMPTS_LIMIT,
  EMAIL_TOKEN_EXPIRATION_SECONDS,
  obscureEmail,
  parseEmailTokenData,
  resetEmailToken,
  serializeEmailTokenData,
} from '../auth/email-two-factor';

const identity = new Hono<{ Bindings: Env; Variables: Variables }>();

/**
 * What a failed login says, whether the address is unknown or the password is
 * wrong. Upstream answers with the same words in both cases
 * (src/api/identity.rs:417, :455) so the response cannot be used to find out
 * which addresses are registered.
 */
const LOGIN_FAILED_MESSAGE = 'Username or password is incorrect. Try again';

// Apply rate limiting to all identity routes
identity.use('*', rateLimitMiddleware('unauthenticated'));

// Password, refresh and auth-request grants use the stricter login bucket.
identity.use('/connect/token', rateLimitMiddleware('login'));

identity.use('/register', rateLimitMiddleware('login'));
// The upstream registration route also uses the login bucket, as upstream
// rate-limits its `register/finish` like any other unauthenticated endpoint.
identity.use('/accounts/register/finish', rateLimitMiddleware('login'));

/**
 * Prelogin: the KDF settings a client should stretch the master password with.
 *
 * The official clients ask at `/identity/accounts/prelogin/password`
 * (upstream `src/api/identity.rs:1190`); `/identity/accounts/prelogin` is the
 * older name, still served. The built-in login page here asks at
 * `/identity/prelogin`, which upstream no longer serves but which is kept for
 * that page.
 *
 * An address that is not registered gets one of a few common settings, picked
 * by a keyed hash of the address, so the answer is stable but does not
 * confirm that the account exists.
 */
function preloginHandler(
  input: (c: Context<{ Bindings: Env; Variables: Variables }>) => Promise<string>,
) {
  return async (c: Context<{ Bindings: Env; Variables: Variables }>) => {
    const email = (await input(c)).toLowerCase().trim();
    const db = getDb(c.env);
    const settings = await preloginKdfSettings(db, c.env.KV, email);
    return c.json(preloginResponse(settings));
  };
}

const preloginBody = async (c: Context<{ Bindings: Env; Variables: Variables }>): Promise<string> => {
  const body = await c.req.json<{ email?: string }>();
  return body.email || '';
};

identity.post('/prelogin', preloginHandler(preloginBody));
identity.post('/accounts/prelogin', preloginHandler(preloginBody));
identity.post('/accounts/prelogin/password', preloginHandler(preloginBody));

/**
 * Main token endpoint - handles password login, refresh, client_credentials, authorization_code
 */
identity.post('/connect/token', async (c) => {
  const contentType = c.req.header('content-type') || '';
  let grant_type: string;
  let email: string | undefined;
  let password: string | undefined;
  let deviceType: string | undefined;
  let deviceIdentifier: string | undefined;
  let deviceName: string | undefined;
  let refreshToken: string | undefined;
  let scope: string | undefined;
  let client_id: string | undefined;
  let devicePushToken: string | undefined;
  let authRequest: string | undefined;
  let code: string | undefined;
  let codeVerifier: string | undefined;
  let redirectUri: string | undefined;
  let clientType: string | undefined;
  let twoFactorProvider: number | undefined;
  let twoFactorToken: string | undefined;
  let twoFactorRemember: number | undefined;

  if (contentType.includes('application/x-www-form-urlencoded')) {
    const formData = await c.req.formData();
    grant_type = formData.get('grant_type') as string;
    email = (formData.get('email') || formData.get('username')) as string;
    password = formData.get('password') as string;
    deviceType = formData.get('deviceType') as string;
    deviceIdentifier = formData.get('deviceIdentifier') as string;
    deviceName = formData.get('deviceName') as string;
    refreshToken = formData.get('refresh_token') as string;
    scope = formData.get('scope') as string;
    client_id = formData.get('client_id') as string;
    devicePushToken = formData.get('DevicePushToken') as string;
    authRequest = formData.get('authRequest') as string;
    code = formData.get('code') as string;
    codeVerifier = formData.get('codeVerifier') as string;
    redirectUri = formData.get('redirect_uri') as string;
    twoFactorProvider = parseProvider(formData.get('twoFactorProvider'));
    twoFactorToken = formData.get('twoFactorToken') as string;
    twoFactorRemember = parseRemember(
      formData.get('twoFactorRemember') ?? formData.get('two_factor_remember') ?? formData.get('twofactorremember')
    );
  } else {
    const body = await c.req.json();
    grant_type = body.grant_type;
    email = body.email;
    password = body.password;
    deviceType = body.deviceType;
    deviceIdentifier = body.deviceIdentifier;
    deviceName = body.deviceName;
    refreshToken = body.refresh_token;
    scope = body.scope;
    client_id = body.client_id;
    devicePushToken = body.DevicePushToken;
    authRequest = body.authRequest;
    code = body.code;
    codeVerifier = body.codeVerifier;
    redirectUri = body.redirect_uri;
    twoFactorProvider = parseProvider(body.twoFactorProvider);
    twoFactorToken = body.twoFactorToken;
    twoFactorRemember = parseRemember(body.twoFactorRemember ?? body.two_factor_remember ?? body.twofactorremember);
  }

  switch (grant_type) {
    case 'password':
      return handlePasswordLogin(c, { email, password, deviceType, deviceIdentifier, deviceName, devicePushToken, authRequest, twoFactorProvider, twoFactorToken, twoFactorRemember });
    case 'refresh_token':
      return handleRefreshToken(c, { refreshToken, deviceIdentifier, deviceType });
    case 'client_credentials':
      return handleClientCredentials(c, { client_id, clientType });
    case 'authorization_code':
      return handleAuthorizationCode(c, { code, codeVerifier, redirectUri, deviceIdentifier, deviceName, deviceType, devicePushToken });
    case 'send_access':
      return handleSendAccessToken(c);
    default:
      return c.json({ error: 'unsupported_grant_type', error_description: `Grant type '${grant_type}' is not supported.` }, 400);
  }
});

/**
 * Handle the send_access grant: an anonymous visitor asks for a Bearer token
 * to read one Send.
 *
 * Upstream (src/auth/send.rs:70) checks the Send is reachable, its access
 * count is not used up, it is not expired or deleted, and its password (when
 * it has one) matches. This port only supports Sends without a password or
 * email verification, because cf_src cannot store either yet, so there is
 * nothing to check but reachability, and the token names the send.
 */
async function handleSendAccessToken(c: Context<{ Bindings: Env; Variables: Variables }>) {
  const contentType = c.req.header('content-type') || '';
  let accessId: string | undefined;
  if (contentType.includes('application/x-www-form-urlencoded')) {
    const form = await c.req.formData();
    accessId = (form.get('send_id') || form.get('sendId')) as string | undefined;
  } else {
    const body = await c.req.json<{ send_id?: string; sendId?: string }>().catch(
      (): { send_id?: string; sendId?: string } => ({}),
    );
    accessId = body.send_id || body.sendId;
  }

  if (!accessId) return c.json({ error: 'invalid_request', error_description: 'send_id cannot be blank' }, 400);

  // The clients send the Send's access id (the uuid encoded URL-safe base64),
  // not the uuid itself.
  const sendId = decodeAccessId(accessId);
  if (!sendId) {
    return c.json({ error: 'invalid_grant', send_access_error_type: 'send_id_invalid' }, 404);
  }

  const db = getDb(c.env);
  const send = await db.select().from(sends).where(eq(sends.uuid, sendId)).get();
  if (!send || !sendAccessible(send, Math.floor(Date.now() / 1000))) {
    return c.json({ error: 'invalid_grant', send_access_error_type: 'send_id_invalid' }, 404);
  }
  if (send.maxAccessCount !== null && (send.accessCount ?? 0) >= send.maxAccessCount) {
    return c.json({ error: 'invalid_grant', send_access_error_type: 'send_id_invalid' }, 404);
  }

  const token = await createSendAccessToken(c.env, sendId);
  return c.json({
    access_token: token,
    expires_in: SEND_DOWNLOAD_EXPIRY_SECONDS,
    token_type: 'Bearer',
    scope: 'api.send.access',
  });
}

/** Decode a Send access id (URL-safe base64 of the UUID bytes) to its UUID. */
function decodeAccessId(accessId: string): string | null {
  try {
    const normalized = accessId.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const bytes = Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
    if (bytes.length !== 16) return null;
    const hex = [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  } catch {
    return null;
  }
}

/**
 * The two-factor provider is a small integer, but clients send it as either a
 * string or a number, and an unparseable or absent value must read as "not
 * provided" rather than as a valid provider id.
 */
function parseProvider(value: unknown): number | undefined {
  if (typeof value === 'number') {
    return Number.isInteger(value) ? value : undefined;
  }
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    return Number.isInteger(parsed) ? parsed : undefined;
  }
  return undefined;
}

/**
 * The remember flag is an integer, where anything other than 1 means "do not
 * remember". Clients send it as either a string or a number.
 */
function parseRemember(value: unknown): number | undefined {
  const parsed = parseProvider(value);
  return parsed === 1 ? 1 : undefined;
}

/**
 * The response that tells a client "prove a second factor before I log you in".
 * TwoFactorProviders names the enabled methods; TwoFactorProviders2 carries
 * per-provider display data, which for the authenticator is null and for the
 * email method is the address the code was sent to, with most of it hidden.
 */
function twoFactorRequiredResponse(providerTypes: number[], errorDescription: string, providers2: Record<number, unknown> = {}) {
  const display: Record<number, unknown> = {};
  for (const type of providerTypes) {
    display[type] = providers2[type] ?? null;
  }

  return {
    error: 'invalid_grant',
    error_description: errorDescription,
    TwoFactorProviders: providerTypes.map(String),
    TwoFactorProviders2: display,
  };
}

type TwoFactorRow = typeof twofactor.$inferSelect;
type DbClient = Awaited<ReturnType<typeof getDb>>;

/** Upstream TwoFactorType::Remember. Not a method a user enables. */
const TWO_FACTOR_REMEMBER_TYPE = 5;

/**
 * The display data for the methods a client has to show.
 *
 * Upstream fills in the email method's address here
 * (src/api/identity.rs:1153); the authenticator has nothing to show.
 *
 * Returns null when a method the client was told about has no record, which
 * upstream treats as a reason to refuse the login
 * (src/api/identity.rs:1154).
 */
async function twoFactorProviderDisplay(
  db: DbClient,
  userId: string,
  providerTypes: number[],
): Promise<Record<number, unknown> | null> {
  const display: Record<number, unknown> = {};

  if (providerTypes.includes(TWO_FACTOR_TYPE_EMAIL)) {
    const emailFactor = await findTwoFactorByType(db, userId, TWO_FACTOR_TYPE_EMAIL);
    const data = emailFactor ? parseEmailTokenData(emailFactor.data) : null;
    if (!data) return null;
    display[TWO_FACTOR_TYPE_EMAIL] = { Email: obscureEmail(data.email) };
  }

  return display;
}

/**
 * What the recovery code check decided.
 */
enum RecoveryOutcome {
  /** The code matched, and the account's second factors have been removed. */
  Accepted,
  /** The code was wrong, or the user has none. */
  Rejected,
}

/**
 * The security stamp to put in a token.
 *
 * Every account has one: registration writes it, and it only moves when the
 * password changes or an administrator suspends the account. An account that
 * somehow has none gets one here, so a token is never issued without a stamp
 * to check it against.
 */
async function ensureSecurityStamp(db: DbClient, user: typeof users.$inferSelect): Promise<string> {
  if (user.securityStamp) return user.securityStamp;

  const stamp = crypto.randomUUID();
  await db.update(users).set({ securityStamp: stamp }).where(eq(users.id, user.id)).run();
  return stamp;
}

/**
 * Check a submitted recovery code and, if it is right, take the account out of
 * the 2FA state.
 *
 * Upstream (src/api/identity.rs:1057): the code is compared without spaces
 * and in lower case, and using it removes every second factor the user has,
 * clears the remember tokens of every device, and throws the recovery code
 * away.
 */
async function verifyRecoveryCode(
  db: DbClient,
  userId: string,
  stored: string | null | undefined,
  submitted: string
): Promise<RecoveryOutcome> {
  const code = normalizeRecoveryCode(submitted);
  if (!checkValidRecoveryCode(stored, code)) {
    return RecoveryOutcome.Rejected;
  }

  await removeAllTwoFactor(db, userId);

  return RecoveryOutcome.Accepted;
}

/** What the remember-token check decided about this login attempt. */
enum RememberOutcome {
  /** The token was neither offered nor applicable, so fall through. */
  NotApplicable,
  /** The token matched this device and this user; skip the second factor. */
  Accepted,
  /** The token was offered but invalid, and the device's copy has been cleared. */
  Rejected,
}

/**
 * Decide whether a submitted remember token lets this login skip the second
 * factor.
 *
 * Only reached when the client asked for the Remember provider. The token must
 * match the one stored on the device, in constant time, and must verify against
 * the device and user it is being presented for. A device with no stored token,
 * or one that does not match, is cleared so a stale value cannot be retried.
 */
async function verifyRememberToken(
  env: Env,
  db: DbClient,
  userId: string,
  device: { id?: string; twofactorRemember?: string | null } | null,
  token: string,
  provider: number
): Promise<RememberOutcome> {
  if (provider !== TWO_FACTOR_REMEMBER_TYPE) {
    return RememberOutcome.NotApplicable;
  }
  if (!device?.id) {
    return RememberOutcome.NotApplicable;
  }

  const stored = device.twofactorRemember;
  if (!stored) {
    return RememberOutcome.Rejected;
  }

  const keyPair = await loadOrCreateRSAKeys(env.KV);
  const matches = constantTimeStringEqual(stored, token)
    && await verifyTwoFactorRememberToken(token, device.id, userId, keyPair.publicKey, twoFactorRememberIssuer(env.DOMAIN));

  if (!matches) {
    await db.update(devices)
      .set({ twofactorRemember: null })
      .where(eq(devices.id, device.id))
      .run();
    return RememberOutcome.Rejected;
  }

  return RememberOutcome.Accepted;
}

/**
 * What a two-factor check decided.
 *
 * The failure carries the message upstream would use, so a client sees the
 * same words it gets from vaultwarden.
 */
type TwoFactorResult =
  | { ok: true }
  | { ok: false; message: string };

/**
 * Verify a two-factor attempt.
 *
 * The authenticator is checked against the time-step code; the email method
 * against the code that was mailed out.
 *
 * On success the matching time step is written back as `last_used`, so the same
 * code cannot be presented twice — a code stays valid for up to 90 seconds
 * because of the ±1 step tolerance, and without this it could be replayed
 * during that whole window.
 *
 * The email method's code can only be used once: it is cleared from the
 * record whether it was right or wrong, and a code that was wrong too often
 * is cleared for good.
 */
async function verifyTwoFactorToken(
  db: DbClient,
  userId: string,
  provider: TwoFactorRow,
  token: string
): Promise<TwoFactorResult> {
  if (provider.type === TWO_FACTOR_TYPE_EMAIL) {
    return verifyEmailTwoFactorToken(db, provider, token);
  }

  if (provider.type !== TWO_FACTOR_TYPE_AUTHENTICATOR) {
    return { ok: false, message: 'Two-step token is invalid. Try again.' };
  }

  const check = await verifyTotp(provider.data ?? '', token, Math.floor(Date.now() / 1000));
  if (!check.valid) {
    return { ok: false, message: 'Two-step token is invalid. Try again.' };
  }

  const lastUsed = provider.lastUsed ?? 0;
  if (check.timeStep !== undefined && check.timeStep <= lastUsed) {
    return { ok: false, message: 'Two-step token is invalid. Try again.' };
  }

  await db.update(twofactor)
    .set({ lastUsed: check.timeStep! })
    .where(eq(twofactor.uuid, provider.uuid))
    .run();

  return { ok: true };
}

/**
 * Check a code that was mailed to the user.
 *
 * Upstream (src/api/core/two_factor/email.rs:275): a wrong code counts as an
 * attempt and, once there have been too many, the code is thrown away so a new
 * one has to be sent. A right code is cleared before the expiry is checked, so
 * it cannot be used twice.
 */
async function verifyEmailTwoFactorToken(
  db: DbClient,
  provider: TwoFactorRow,
  token: string
): Promise<TwoFactorResult> {
  const data = parseEmailTokenData(provider.data);
  if (!data || !data.lastToken) {
    return { ok: false, message: 'No token available!' };
  }

  if (!emailTokenMatches(data.lastToken, token)) {
    let counted = addEmailTokenAttempt(data);
    if (counted.attempts >= EMAIL_TOKEN_ATTEMPTS_LIMIT) {
      counted = resetEmailToken(counted);
    }
    await db.update(twofactor)
      .set({ data: serializeEmailTokenData(counted), updatedAt: Math.floor(Date.now() / 1000) })
      .where(eq(twofactor.uuid, provider.uuid))
      .run();
    return { ok: false, message: 'Token is invalid!' };
  }

  // The code was right, so it is used up before the expiry is looked at.
  await db.update(twofactor)
    .set({
      data: serializeEmailTokenData(resetEmailToken(data)),
      updatedAt: Math.floor(Date.now() / 1000),
    })
    .where(eq(twofactor.uuid, provider.uuid))
    .run();

  const now = Math.floor(Date.now() / 1000);
  if (data.tokenSent + EMAIL_TOKEN_EXPIRATION_SECONDS < now) {
    return { ok: false, message: 'Token has expired' };
  }

  return { ok: true };
}

/**
 * Handle password-based login
 */
async function handlePasswordLogin(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  params: {
    email?: string;
    password?: string;
    deviceType?: string;
    deviceIdentifier?: string;
    deviceName?: string;
    devicePushToken?: string;
    authRequest?: string;
    twoFactorProvider?: number;
    twoFactorToken?: string;
    twoFactorRemember?: number;
  }
) {
  const { email, password, deviceType, deviceIdentifier, deviceName, devicePushToken, authRequest, twoFactorProvider, twoFactorToken, twoFactorRemember } = params;

  if (!email || !password) {
    return c.json({ error: 'invalid_grant', error_description: LOGIN_FAILED_MESSAGE }, 400);
  }

  const db = getDb(c.env);
  const normalizedEmail = email.toLowerCase().trim();

  // Find user
  const user = await db.select().from(users).where(eq(users.email, normalizedEmail)).get();

  // Verify the master password hash the client sent. An address that is not
  // registered runs the same amount of work and fails the same way, so the
  // response says nothing about whether the account exists.
  const passwordValid = await checkValidPassword(user, password);

  if (!user || !passwordValid) {
    // Only a known account gets a failed attempt recorded.
    if (user) {
      await db.update(users)
        .set({
          failedLoginAttempts: (user.failedLoginAttempts || 0) + 1,
          lastFailedLogin: Math.floor(Date.now() / 1000),
        })
        .where(eq(users.id, user.id))
        .run();
    }

    return c.json({ error: 'invalid_grant', error_description: LOGIN_FAILED_MESSAGE }, 400);
  }

  // Check if user is enabled. Upstream checks the password first, so a
  // suspended account is only reported as such to someone who knows the
  // password.
  if (user.enabled === 0) {
    return c.json({ error: 'invalid_grant', error_description: 'This account has been suspended.' }, 400);
  }

  // Reset failed login attempts on successful login
  if (user.failedLoginAttempts && user.failedLoginAttempts > 0) {
    await db.update(users)
      .set({ failedLoginAttempts: 0, lastFailedLogin: null })
      .where(eq(users.id, user.id))
      .run();
  }

  // Check if 2FA is required. Only the methods a user can log in with count;
  // the internal types, such as a pending email setup, do not, and neither
  // does a method the server could not actually use.
  const twoFactorMethods = await findTwoFactorMethods(db, user.id);
  const twoFactorProviders = usableTwoFactorProviders(twoFactorMethods, isMailEnabled(c.env));

  // A user with second factors set up, but none this server can use, cannot
  // log in: there would be no way to prove who they are.
  if (twoFactorMethods.length > 0 && twoFactorProviders.length === 0) {
    return c.json({
      error: 'invalid_grant',
      error_description: 'No enabled and usable two factor providers are available for this account',
    }, 400);
  }

  // Resolve the device. A device created here is written with created_at and
  // updated_at equal, mirroring upstream's save(false): updated_at only moves
  // forward once a login succeeds, which is what marks it no longer new. An
  // existing device is not touched until that point, so a prompt for the second
  // factor leaves it eligible to receive the new-device notice on the retry.
  const deviceToken = crypto.randomUUID();
  const now = Math.floor(Date.now() / 1000);

  let device: typeof devices.$inferSelect | null = null;
  if (deviceIdentifier) {
    device = await db.select().from(devices)
      .where(and(eq(devices.userId, user.id), eq(devices.identifier, deviceIdentifier)))
      .get() ?? null;
  }

  let isNewDevice = false;
  if (device) {
    isNewDevice = device.createdAt === device.updatedAt;
  } else if (deviceIdentifier) {
    isNewDevice = true;
    device = {
      id: crypto.randomUUID(),
      userId: user.id,
      name: deviceName || 'Unknown',
      type: parseInt(deviceType || '0'),
      identifier: deviceIdentifier,
      refreshToken: deviceToken,
      token: deviceToken,
      pushToken: devicePushToken || null,
      twofactorRemember: null,
      createdAt: now,
      updatedAt: now,
    };
    await db.insert(devices).values(device).run();
  }

  // Second factor. This runs after the device is resolved because the remember
  // token lives on the device row and is what lets one device skip the factor.
  if (twoFactorProviders.length > 0 && !authRequest) {
    const providerTypes = twoFactorProviders.map((tf) => tf.type);

    // The display data a client shows while it asks for the code. Upstream
    // refuses the login when a method it was told about has no record.
    const display = await twoFactorProviderDisplay(db, user.id, providerTypes);
    if (display === null) {
      return c.json({ error: 'invalid_grant', error_description: 'No twofactor email registered' }, 400);
    }

    // The client resubmits the provider it used and the token it obtained. Both
    // are optional on the first attempt, which is the prompt for 2FA.
    // The provider is checked before the token, matching upstream.
    // Remember and RecoveryCode are special: they are not methods the user
    // enables, so they are not held against the enabled list here and fail
    // later, at the token check, when the device carries no remember token.
    const provider = twoFactorProvider ?? twoFactorProviders[0]!.type;
    const isSpecial = provider === TWO_FACTOR_REMEMBER_TYPE || provider === TWO_FACTOR_TYPE_RECOVERY_CODE;
    const selected = twoFactorProviders.find((tf) => tf.type === provider && tf.enabled === 1);

    if (!selected && !isSpecial) {
      return c.json(twoFactorRequiredResponse(providerTypes, 'Invalid two factor provider', display), 400);
    }

    const token = twoFactorToken?.trim();
    if (!token) {
      return c.json(twoFactorRequiredResponse(providerTypes, 'Two factor required.', display), 400);
    }

    if (provider === TWO_FACTOR_TYPE_RECOVERY_CODE) {
      // A recovery code is used up by using it, so it is checked before the
      // remember token: the account is about to lose its second factors.
      const outcome = await verifyRecoveryCode(db, user.id, user.totpRecover, token);
      if (outcome === RecoveryOutcome.Rejected) {
        // Upstream answers this one with a plain error, without the list of
        // providers (src/api/identity.rs:1061).
        return c.json({ error: 'invalid_grant', error_description: 'Two-step token is invalid. Try again.' }, 400);
      }

      // The account is no longer in a 2FA state, so the device's remember
      // token is cleared in memory too: saving the device later would
      // otherwise put it back.
      if (device) device.twofactorRemember = null;

      // The owner is told that the account was recovered, so they know to
      // change their master password.
      if (isMailEnabled(c.env)) {
        c.executionCtx.waitUntil(
          sendRecoverTwoFactor(c.env, {
            email: user.email!,
            ip: getClientIp(c),
            at: now,
          }).catch((error: unknown) => {
            console.error(JSON.stringify({ event: 'recover_twofactor_email_failed', error: String(error) }));
          })
        );
      }
    } else {
      const rememberState = await verifyRememberToken(c.env, db, user.id, device, token, provider);
      if (rememberState === RememberOutcome.Accepted) {
        // A remembered device skips the second factor entirely.
      } else if (rememberState === RememberOutcome.Rejected) {
        return c.json(
          twoFactorRequiredResponse(providerTypes, '2FA Remember token not provided or expired', display),
          400
        );
      } else if (!selected) {
        return c.json(twoFactorRequiredResponse(providerTypes, 'Invalid two factor provider', display), 400);
      } else {
        const verified = await verifyTwoFactorToken(db, user.id, selected, token);
        if (!verified.ok) {
          return c.json(
            twoFactorRequiredResponse(providerTypes, verified.message, display),
            400
          );
        }
      }
    }
  }

  // The stored hash may have been made with an older iteration count. Now
  // that the password and the second factor are both known to be right,
  // rewrite it with the current one, so raising the count later needs no data
  // migration.
  if (passwordNeedsRehash(user)) {
    await setUserPassword(db, user.id, password);
  }

  // New-device notice. With REQUIRE_DEVICE_EMAIL off (the default), delivery is
  // best-effort and runs after the response, so a slow or failing mail service
  // cannot delay or fail the login (upstream #5856). With it on, a failed send
  // fails the login, matching upstream's require_device_email.
  if (device && isNewDevice && isMailEnabled(c.env)) {
    const notice = {
      email: user.email!,
      ip: getClientIp(c),
      deviceName: upcaseFirst(device.name || 'Unknown'),
      deviceType: deviceTypeName(device.type),
      at: now,
    };
    if (requireDeviceEmail(c.env)) {
      try {
        await sendNewDeviceLoggedIn(c.env, notice);
      } catch (error) {
        console.error(JSON.stringify({ event: 'new_device_email_failed', error: String(error) }));
        return c.json({
          error: 'invalid_grant',
          error_description: 'Could not send login notification email. Please contact your administrator.',
        }, 400);
      }
    } else {
      c.executionCtx.waitUntil(
        sendNewDeviceLoggedIn(c.env, notice).catch((error: unknown) => {
          console.error(JSON.stringify({ event: 'new_device_email_failed', error: String(error) }));
        })
      );
    }
  }

  // Persist the successful login. updated_at is moved past created_at even when
  // the login lands in the same second the device was created, so a later login
  // does not mistake it for a new device again.
  if (device) {
    const updatedAt = Math.max(now, (device.createdAt ?? now) + 1);
    await db.update(devices)
      .set({
        name: deviceName || device.name,
        type: parseInt(deviceType || String(device.type)),
        pushToken: devicePushToken || device.pushToken,
        updatedAt,
      })
      .where(eq(devices.id, device.id))
      .run();
    device.updatedAt = updatedAt;
  }

  // Generate tokens
  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const emailVerified = !isMailEnabled(c.env) || user.emailVerified === 1;
  const tokens = await createTokenPair(
    {
      id: user.id,
      email: user.email!,
      name: user.name || undefined,
      premium: user.premium === 1,
      email_verified: emailVerified,
      security_stamp: await ensureSecurityStamp(db, user),
    },
    keyPair.privateKey,
    ISSUERS.LOGIN,
    device?.id
  );

  // A fresh remember token goes out only when the client asked to be remembered
  // and the account's remember feature is not switched off. Refreshing on every
  // such login keeps an actively used device trusted without extending the
  // original token's lifetime.
  let rememberToken: string | null = null;
  if (device?.id && twoFactorRemember === 1) {
    rememberToken = await createTwoFactorRememberToken(
      device.id, user.id, keyPair.privateKey, twoFactorRememberIssuer(c.env.DOMAIN), TWO_FACTOR_REMEMBER_DAYS,
    );
    await db.update(devices)
      .set({ twofactorRemember: rememberToken })
      .where(eq(devices.id, device.id))
      .run();
  }

  return c.json({
    access_token: tokens.accessToken,
    expires_in: 3600 * 2, // 2 hours
    token_type: 'Bearer',
    refresh_token: tokens.refreshToken,
    Key: user.akey,
    PrivateKey: user.privateKey,
    Kdf: user.clientKdfType,
    KdfIterations: user.clientKdfIter,
    KdfMemory: user.clientKdfMemory,
    KdfParallelism: user.clientKdfParallelism,
    ForcePasswordReset: false,
    MasterPasswordPolicy: null,
    TwoFactorToken: rememberToken,
    scope: 'api offline_access',
    AccountKeys: accountKeys(user),
    UserDecryptionOptions: userDecryptionOptions(user),
  });
}

/**
 * Handle refresh token
 */
async function handleRefreshToken(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  params: { refreshToken?: string; deviceIdentifier?: string; deviceType?: string }
) {
  const { refreshToken, deviceIdentifier, deviceType } = params;

  if (!refreshToken) {
    return c.json({ error: 'invalid_grant', error_description: 'refresh_token is required.' }, 400);
  }

  try {
    const keyPair = await loadOrCreateRSAKeys(c.env.KV);
    const payload = await verifyJWT(refreshToken, keyPair.publicKey);

    // The refresh token names the device (upstream's `RefreshJwtClaims.device_token`,
    // src/auth.rs:1492); older tokens named the account, so both are looked up.
    if (!payload.sub) {
      return c.json({ error: 'invalid_grant', error_description: 'Invalid refresh token.' }, 400);
    }

    const db = getDb(c.env);

    // Find the device
    const device = await db.select().from(devices)
      .where(eq(devices.id, payload.sub as string))
      .get();

    if (!device) {
      return c.json({ error: 'invalid_grant', error_description: 'Device not found.' }, 400);
    }

    // Find the user
    const user = await db.select().from(users).where(eq(users.id, device.userId)).get();
    if (!user || user.enabled === 0) {
      return c.json({ error: 'invalid_grant', error_description: 'User not found or disabled.' }, 400);
    }

    // Generate new tokens
    const tokens = await createTokenPair(
      {
        id: user.id,
        email: user.email!,
        name: user.name || undefined,
        premium: user.premium === 1,
        email_verified: !isMailEnabled(c.env) || user.emailVerified === 1,
        security_stamp: await ensureSecurityStamp(db, user),
      },
      keyPair.privateKey,
      ISSUERS.LOGIN,
      device.id
    );

    return c.json({
      access_token: tokens.accessToken,
      expires_in: 3600 * 2,
      token_type: 'Bearer',
      refresh_token: tokens.refreshToken,
      Key: user.akey,
      PrivateKey: user.privateKey,
      Kdf: user.clientKdfType,
      KdfIterations: user.clientKdfIter,
      KdfMemory: user.clientKdfMemory,
      KdfParallelism: user.clientKdfParallelism,
      ForcePasswordReset: false,
      MasterPasswordPolicy: null,
      scope: 'api offline_access',
      AccountKeys: accountKeys(user),
      UserDecryptionOptions: userDecryptionOptions(user),
    });
  } catch (error) {
    return c.json({ error: 'invalid_grant', error_description: 'Invalid refresh token.' }, 400);
  }
}

/**
 * Handle client_credentials grant (API key login)
 */
async function handleClientCredentials(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  params: { client_id?: string; clientType?: string }
) {
  // API key authentication
  const authHeader = c.req.header('Authorization');
  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return c.json({ error: 'invalid_client' }, 401);
  }

  const decoded = atob(authHeader.substring(6));
  const [clientId, clientSecret] = decoded.split(':');

  if (!clientId || !clientSecret) {
    return c.json({ error: 'invalid_client' }, 401);
  }

  const db = getDb(c.env);

  // Check if it's an organization API key
  const apiKey = await db.select().from(organizationApiKey)
    .where(and(
      eq(organizationApiKey.id, clientId),
      eq(organizationApiKey.key, clientSecret),
      eq(organizationApiKey.enabled, 1)
    ))
    .get();

  if (!apiKey) {
    return c.json({ error: 'invalid_client' }, 401);
  }

  // Generate token for organization API key
  const keyPair = await loadOrCreateRSAKeys(c.env.KV);
  const token = await signJWT(
    {
      sub: clientId,
      email: '',
    },
    keyPair.privateKey,
    '1h',
    ISSUERS.ORG_API_KEY
  );

  return c.json({
    access_token: token,
    expires_in: 3600,
    token_type: 'Bearer',
    refresh_token: null,
    Key: null,
    PrivateKey: null,
  });
}

/**
 * Handle authorization_code grant (SSO)
 */
async function handleAuthorizationCode(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  params: { code?: string; codeVerifier?: string; redirectUri?: string; deviceIdentifier?: string; deviceName?: string; deviceType?: string; devicePushToken?: string }
) {
  // SSO flow - for now return not implemented
  return c.json({ error: 'not_implemented', error_description: 'SSO is not yet implemented.' }, 501);
}

/**
 * User registration (the pre-2026 path the built-in page and the admin tests
 * use). The official clients register through `/accounts/register/finish`.
 *
 * No verification token is required here, and an existing account is refused
 * with "User already exists."; `/accounts/register/finish` follows upstream's
 * stricter rules instead.
 */
identity.post('/register', async (c) => {
  const body = await c.req.json<RegisterBody>();
  const error = await createRegisteredUser(c, body, { requireVerification: false, requireKeys: false });
  return error ?? c.json({});
});

/**
 * Registration step 1: mint the verification token.
 *
 * With mail configured and signups verification turned on, upstream mails a
 * link and answers 204. This deployment has no such switch (upstream default:
 * off), so the token goes straight back to the client, which is also what
 * upstream does when `SIGNUPS_VERIFY` is off — the client then carries it into
 * `register/finish` (src/api/identity.rs:1241-1268).
 */
identity.post('/accounts/register/send-verification-email', async (c) => {
  const body = await c.req.json<{ email?: string; name?: string }>();
  const email = body.email?.trim() ?? '';
  if (!email) {
    return c.json({ error: 'The Email field is required.' }, 400);
  }

  const db = getDb(c.env);
  const normalizedEmail = email.toLowerCase();

  // Upstream allows this when signups are open, or when mail is not configured
  // and the address was invited (src/api/identity.rs:1235).
  if (!signupsAllowed(c.env)) {
    const invited = await db.select({ email: invitations.email })
      .from(invitations).where(eq(invitations.email, normalizedEmail)).get();
    if (!invited) {
      return c.json({ error: 'Registration not allowed or user already exists' }, 400);
    }
  }

  const token = await createRegistrationToken(c.env, normalizedEmail, body.name);
  return c.json(token);
});

/**
 * Registration step 2a: the client reports the mailed link was clicked.
 *
 * Only a token minted while mail was enabled carries `verified: true`, so
 * without mail configured this always refuses, exactly as upstream does.
 * Ref: src/api/identity.rs:1272-1290.
 */
identity.post('/accounts/register/verification-email-clicked', async (c) => {
  const body = await c.req.json<{ email?: string; emailVerificationToken?: string }>();
  const email = (body.email ?? '').toLowerCase();
  const claims = await readRegistrationToken(c.env, body.emailVerificationToken ?? '', email);
  if (!claims || claims.verified !== true) {
    return c.json({ error: 'Expired link. Please restart registration or try logging in. You may already have an account' }, 400);
  }

  const db = getDb(c.env);
  const existing = await db.select({ passwordHash: users.passwordHash, privateKey: users.privateKey })
    .from(users).where(eq(users.email, email)).get();
  if (existing && (existing.passwordHash || existing.privateKey)) {
    return c.json({ error: 'Expired link. Please restart registration or try logging in. You may already have an account' }, 400);
  }

  return c.body(null, 200);
});

/**
 * Registration step 2b: create the account.
 *
 * Upstream requires a verification token, an organization invite or an
 * emergency-access invite, plus a key pair, before the account is written
 * (src/api/core/accounts.rs:515-620).
 */
identity.post('/accounts/register/finish', async (c) => {
  const body = await c.req.json<RegisterBody>();
  const error = await createRegisteredUser(c, body, { requireVerification: true, requireKeys: true });
  return error ?? c.json({ object: 'registerFinish' });
});

/**
 * Create (or complete an invited) account from a registration request.
 *
 * Returns the error response when the request is refused, or null after the
 * account has been written. The legacy route and the upstream-shaped
 * `register/finish` share this, and differ only in how much is required:
 * upstream insists on a verification token and a key pair, the older route
 * accepts neither.
 */
async function createRegisteredUser(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  body: RegisterBody,
  options: { requireVerification: boolean; requireKeys: boolean },
): Promise<Response | null> {
  // The current clients send the password material under
  // `masterPasswordAuthentication` and `masterPasswordUnlock`, with the key
  // pair under `userAsymmetricKeys` (older: `accountKeys`); even older ones
  // send `masterPasswordHash` and `key`. Upstream accepts all shapes
  // (src/api/core/accounts.rs:111-160).
  const compat = parseRegisterPayload(body);
  const { email, masterPasswordHint } = body;
  const db = getDb(c.env);

  if (!email || !compat.hash) {
    return c.json({ error: 'Email and master password hash are required.' }, 400);
  }

  const normalizedEmail = email.toLowerCase().trim();

  // The verification token is checked before anything is written. Its claims
  // also carry the display name the signup form collected and whether the
  // address was proven (upstream `RegisterVerifyClaims`, src/auth.rs:464).
  let verifiedName: string | undefined;
  let emailVerified = false;
  if (options.requireVerification) {
    const token = body.emailVerificationToken;
    if (!token) {
      return c.json({ error: 'Registration is missing required parameters' }, 400);
    }
    const claims = await readRegistrationToken(c.env, token, normalizedEmail);
    if (!claims) {
      return c.json({ error: 'Email verification token does not match email' }, 400);
    }
    verifiedName = claims.name ?? undefined;
    emailVerified = claims.verified === true;
  }

  // Upstream's ValidatedAccountKeys: the key pair is what makes the vault
  // usable, so `register/finish` refuses a request without one.
  const modernKeys = body.userAsymmetricKeys;
  const legacyKeys = body.keys;
  const accountKeys = body.accountKeys;
  const privateKey = modernKeys?.encryptedPrivateKey ?? legacyKeys?.encrypted_private_key
    ?? accountKeys?.publicKeyEncryptionKeyPair?.wrappedPrivateKey
    ?? accountKeys?.encryptedPrivateKey
    ?? accountKeys?.userKeyEncryptedAccountPrivateKey
    ?? null;
  const publicKey = modernKeys?.publicKey ?? legacyKeys?.public_key
    ?? accountKeys?.publicKeyEncryptionKeyPair?.publicKey
    ?? accountKeys?.publicKey
    ?? accountKeys?.accountPublicKey
    ?? null;
  if (options.requireKeys && (!privateKey || !publicKey)) {
    return c.json({ error: 'PublicKey and WrappedPrivateKey not found in RequestModel' }, 400);
  }

  // The current format repeats the KDF settings in both places; a client that
  // sends different ones, or a salt that is not the address, is malformed.
  if (compat.unprocessable) {
    return c.json({ error: 'Unexpected RegisterData format' }, 422);
  }

  // An account an administrator invited is created without a password, so the
  // address can finish registering; one that already has a password cannot
  // register again. Upstream makes the same distinction
  // (src/api/core/accounts.rs:598, :380).
  const existing = await db.select({ id: users.id, passwordHash: users.passwordHash })
    .from(users).where(eq(users.email, normalizedEmail)).get();
  if (existing?.passwordHash) {
    return c.json({
      error: options.requireVerification ? 'Registration not allowed or user already exists' : 'User already exists.',
    }, 400);
  }

  // Registration is open unless switched off, and an invited address may
  // register either way (upstream's `is_signup_allowed`, config.rs:1711).
  if (!signupsAllowed(c.env) && !existing) {
    const invited = await db.select({ email: invitations.email })
      .from(invitations).where(eq(invitations.email, normalizedEmail)).get();
    if (!invited) {
      return c.json({ error: 'Registration not allowed or user already exists' }, 400);
    }
  }

  const now = Math.floor(Date.now() / 1000);
  const securityStamp = crypto.randomUUID();
  const iterations = compat.kdf.iterations || 600000;

  // The client's hash is hashed again before it is stored, as upstream's
  // set_password does. The salt and the server's iteration count live inside
  // the stored string; the client's own KDF settings are kept separately.
  const passwordHash = await createPasswordVerifier(compat.hash);

  const newUser = {
    // An invited account already has a row; registering completes it rather
    // than creating a second one.
    id: existing?.id ?? crypto.randomUUID(),
    email: normalizedEmail,
    // The signup form's name arrives in the verification token.
    name: verifiedName ?? body.name ?? '',
    passwordHash: passwordHash,
    passwordIterations: SERVER_PASSWORD_ITERATIONS,
    clientKdfType: compat.kdf.type || 0,
    clientKdfIter: iterations,
    clientKdfMemory: compat.kdf.memory || null,
    clientKdfParallelism: compat.kdf.parallelism || null,
    akey: compat.key ?? legacyKeys?.encrypted_private_key ?? null,
    privateKey: privateKey,
    publicKey: publicKey,
    securityStamp: securityStamp,
    masterPasswordHint: masterPasswordHint || null,
    equivalentDomains: '[]',
    excludedGlobals: '[]',
    emailVerified: emailVerified ? 1 : 0,
    emailVerifiedAt: emailVerified ? now : null,
    enabled: 1,
    createdAt: existing ? undefined : now,
    updatedAt: now,
    premium: 0,
    maxStorageGb: 0,
  };

  if (existing) {
    await db.update(users).set(newUser).where(eq(users.id, existing.id)).run();
    // The invitation has served its purpose.
    await db.delete(invitations).where(eq(invitations.email, normalizedEmail)).run();
  } else {
    await db.insert(users).values(newUser).run();
  }

  return null;
}

/** The claims a registration-verification token carries (upstream `RegisterVerifyClaims`). */
interface RegisterVerifyClaims {
  sub: string;
  name?: string;
  verified: boolean;
}

/**
 * Mint the registration-verification token: the address, the display name the
 * signup form collected, and whether the address was proven. Thirty minutes,
 * as upstream gives it (src/auth.rs:478).
 */
async function createRegistrationToken(
  env: Env,
  email: string,
  name: string | undefined,
): Promise<string> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return signJWT(
    { sub: email, name, verified: false },
    keyPair.privateKey,
    30 * 60,
    registerVerifyIssuer(env.DOMAIN),
  );
}

/** Verify a registration-verification token and check its subject. */
async function readRegistrationToken(
  env: Env,
  token: string,
  email: string,
): Promise<RegisterVerifyClaims | null> {
  if (!token) return null;
  try {
    const keyPair = await loadOrCreateRSAKeys(env.KV);
    const payload = await verifyJWT(token, keyPair.publicKey, registerVerifyIssuer(env.DOMAIN));
    if (typeof payload.sub !== 'string' || payload.sub.toLowerCase() !== email) return null;
    return {
      sub: payload.sub,
      name: typeof payload.name === 'string' ? payload.name : undefined,
      verified: payload.verified === true,
    };
  } catch {
    return null;
  }
}

/** What a registration request can carry, across both payload formats. */
interface RegisterBody {
  email?: string;
  masterPasswordHint?: string;
  name?: string;
  // The older flat format.
  masterPasswordHash?: string;
  key?: string;
  keys?: { public_key: string; encrypted_private_key: string };
  kdf?: number;
  kdfIterations?: number;
  kdfMemory?: number;
  kdfParallelism?: number;
  // The current format.
  masterPasswordAuthentication?: {
    kdf?: { kdfType?: number; iterations?: number; memory?: number; parallelism?: number };
    salt?: string;
    masterPasswordAuthenticationHash?: string;
  };
  masterPasswordUnlock?: {
    kdf?: { kdfType?: number; iterations?: number; memory?: number; parallelism?: number };
    salt?: string;
    masterKeyWrappedUserKey?: string;
  };
  /**
   * The key pair, in the shape the current clients send. `accountKeys` is the
   * older name for the same thing (both are accepted, as upstream does).
   *
   * The 2026 Web Vault sends `accountKeys` with the v2 layout
   * (`publicKeyEncryptionKeyPair`); older clients send `userAsymmetricKeys` or
   * flat `publicKey`/`encryptedPrivateKey`. cf_src has no columns for the v2
   * signature key pair or security state, so those are ignored and the account
   * is created as a v1 account, which the clients unlock the same way.
   */
  userAsymmetricKeys?: { publicKey?: string; encryptedPrivateKey?: string };
  accountKeys?: {
    publicKey?: string;
    encryptedPrivateKey?: string;
    userKeyEncryptedAccountPrivateKey?: string;
    accountPublicKey?: string;
    publicKeyEncryptionKeyPair?: { wrappedPrivateKey?: string; publicKey?: string; signedPublicKey?: string };
    signatureKeyPair?: { signatureAlgorithm?: string; wrappedSigningKey?: string; verifyingKey?: string };
    securityState?: { securityState?: string; securityVersion?: number };
  };
  /** Issued by `register/send-verification-email`; required by `register/finish`. */
  emailVerificationToken?: string;
}

/** The password material of a registration, whichever shape it arrived in. */
function parseRegisterPayload(body: RegisterBody): {
  hash: string | undefined;
  key: string | undefined;
  kdf: { type: number; iterations: number; memory: number | null; parallelism: number | null };
  unprocessable: boolean;
} {
  const auth = body.masterPasswordAuthentication;
  const unlock = body.masterPasswordUnlock;

  if (auth || unlock) {
    const kdf = auth?.kdf ?? unlock?.kdf ?? {};
    const email = (body.email ?? '').trim().toLowerCase();
    // A mismatch between the two copies, or a salt that is not the address,
    // means the client built the request wrong.
    const mismatch = JSON.stringify(auth?.kdf ?? {}) !== JSON.stringify(unlock?.kdf ?? {})
      || (auth?.salt !== undefined && auth.salt !== email)
      || (unlock?.salt !== undefined && unlock.salt !== email);
    return {
      hash: auth?.masterPasswordAuthenticationHash,
      key: unlock?.masterKeyWrappedUserKey,
      kdf: {
        type: kdf.kdfType ?? 0,
        iterations: kdf.iterations ?? 600000,
        memory: kdf.memory ?? null,
        parallelism: kdf.parallelism ?? null,
      },
      unprocessable: mismatch,
    };
  }

  return {
    hash: body.masterPasswordHash,
    key: body.key,
    kdf: {
      type: body.kdf ?? 0,
      iterations: body.kdfIterations ?? 600000,
      memory: body.kdfMemory ?? null,
      parallelism: body.kdfParallelism ?? null,
    },
    unprocessable: false,
  };
}

export default identity;
