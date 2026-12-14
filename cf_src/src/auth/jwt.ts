import * as jose from 'jose';

// Token issuers matching Vaultwarden
export const ISSUERS = {
  LOGIN: 'https://vaultwarden.com',
  ADMIN: 'https://vaultwarden.com/admin',
  SEND: 'https://vaultwarden.com/send',
  ORG_API_KEY: 'https://vaultwarden.com/org-api-key',
  FILE_DOWNLOAD: 'https://vaultwarden.com/file-download',
  EMERGENCY_ACCESS_INVITE: 'https://vaultwarden.com/emergency-access-invite',
  REGISTRATION: 'https://vaultwarden.com/registration-verification',
  TWO_FACTOR_REMEMBER: 'https://vaultwarden.com/two-factor-remember',
  PUBLIC_API: 'https://vaultwarden.com/public-api',
} as const;

/**
 * Issuer for two-factor verification tokens (upstream's JWT_2FA_AUTH_ISSUER).
 *
 * Unlike the fixed issuers above, this one is derived from the configured
 * DOMAIN, matching upstream (`format!("{}|api.2fa", domain_origin)`), so two
 * deployments on different domains never accept each other's tokens.
 */
export function twoFactorAuthIssuer(domain: string): string {
  return `${domainOrigin(domain)}|api.2fa`;
}

/**
 * Issuer for the "remember this device" token (upstream's
 * JWT_2FA_REMEMBER_ISSUER, `format!("{}|2faremember", domain_origin)`).
 *
 * Derived from DOMAIN like the two-factor verification issuer above, so
 * remember tokens are not portable between deployments either.
 */
export function twoFactorRememberIssuer(domain: string): string {
  return `${domainOrigin(domain)}|2faremember`;
}

/** Scheme + host + port of a URL, without any path or trailing slash. */
function domainOrigin(domain: string): string {
  try {
    const parsed = new URL(domain);
    return parsed.origin;
  } catch {
    return domain;
  }
}

/**
 * Issuer for the registration-verification token (upstream's
 * JWT_REGISTER_VERIFY_ISSUER, `format!("{}|register_verify", domain_origin)`).
 *
 * The token is minted by `POST /identity/accounts/register/send-verification-email`
 * and checked again by `register/finish`, so the address being registered is
 * proven before the account is created.
 */
export function registerVerifyIssuer(domain: string): string {
  return `${domainOrigin(domain)}|register_verify`;
}

/**
 * Issuer for the organization invitation token (upstream's `JWT_INVITE_ISSUER`,
 * `format!("{}|invite", domain_origin)`).
 *
 * The invitation mail carries a token bound to the invited address, the
 * organization and the membership, and `POST /api/organizations/:id/users/:id/accept`
 * decodes it again.
 */
export function inviteIssuer(domain: string): string {
  return `${domainOrigin(domain)}|invite`;
}

export const ACCESS_TOKEN_EXPIRY = '2h';
export const REFRESH_TOKEN_EXPIRY_DESKTOP = 30 * 24 * 60 * 60; // 30 days
export const REFRESH_TOKEN_EXPIRY_MOBILE = 90 * 24 * 60 * 60; // 90 days
/** Admin panel session lifetime, matching upstream's ADMIN_SESSION_LIFETIME default. */
export const ADMIN_SESSION_EXPIRY = 20 * 60; // 20 minutes
export const ADMIN_SESSION_SUBJECT = 'admin_panel';
/**
 * Lifetime of the "remember this device" token, matching upstream's
 * two_factor_remember_days default. Upstream validates the configured value
 * into 1..=90 days.
 */
export const TWO_FACTOR_REMEMBER_DAYS = 30;
/**
 * Lifetime of the two-factor userVerificationToken, matching upstream's five
 * minutes (src/auth/two_factor.rs:116).
 */
export const TWO_FACTOR_AUTH_TOKEN_EXPIRY = 5 * 60;
export const SECURITY_STAMP_KEY = 'security_stamp';
export const RSA_KEY_SIZE = 2048;
const KV_RSA_KEY_PREFIX = 'jwt_rsa_key_';

export interface TokenPayload {
  sub: string;         // user id or device id
  email?: string;
  name?: string;
  premium?: boolean;
  /**
   * Whether the address is verified. Upstream names this claim
   * `email_verified` (src/auth.rs:213), and the clients read that name from the
   * access token to decide how the account is shown.
   */
  email_verified?: boolean;
  security_stamp?: string;
  /** Whether the two-factor method this token refers to is already enabled. */
  enabled?: boolean;
  /** The base32 secret a two-factor verification token is bound to. */
  authenticatorKey?: string;
  /** The organization and membership an invitation token names (src/auth/invite-token.ts). */
  org_id?: string;
  member_id?: string;
  invited_by_email?: string | null;
  /** The user a remembered device belongs to (remember tokens carry this too). */
  user_uuid?: string;
  /**
   * The attachment an attachment download token refers to, next to `sub`,
   * which carries the item it belongs to (upstream's `FileDownloadClaims`,
   * src/auth.rs:439).
   */
  fileId?: string;
  [key: string]: unknown;
}

export interface JWTPair {
  accessToken: string;
  refreshToken: string;
}

/**
 * Generate RSA-2048 key pair for RS256 signing
 */
export async function generateRSAKeyPair(): Promise<CryptoKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: RSA_KEY_SIZE,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );

  // Workers' SubtleCrypto.generateKey is typed as returning `CryptoKey | CryptoKeyPair`
  // (the broad DOM lib union), but an RSA algorithm always yields a key pair.
  return keyPair as CryptoKeyPair;
}

/**
 * Export RSA key pair to JWK format
 */
export async function exportRSAKeys(keyPair: CryptoKeyPair): Promise<{ publicJWK: jose.JWK; privateJWK: jose.JWK }> {
  // exportKey is typed as `ArrayBuffer | JsonWebKey`; the 'jwk' format always
  // resolves the union to a JsonWebKey.
  const publicJWK = await crypto.subtle.exportKey('jwk', keyPair.publicKey) as jose.JWK;
  const privateJWK = await crypto.subtle.exportKey('jwk', keyPair.privateKey) as jose.JWK;
  return { publicJWK, privateJWK };
}

/**
 * Store RSA keys in KV
 */
export async function storeRSAKeys(kv: KVNamespace, keys: { publicJWK: jose.JWK; privateJWK: jose.JWK }): Promise<void> {
  await kv.put(`${KV_RSA_KEY_PREFIX}public`, JSON.stringify(keys.publicJWK));
  await kv.put(`${KV_RSA_KEY_PREFIX}private`, JSON.stringify(keys.privateJWK));
}

/**
 * Load RSA keys from KV, generating new ones if not found
 */
export async function loadOrCreateRSAKeys(kv: KVNamespace): Promise<CryptoKeyPair> {
  const publicJWKStr = await kv.get(`${KV_RSA_KEY_PREFIX}public`);
  const privateJWKStr = await kv.get(`${KV_RSA_KEY_PREFIX}private`);

  if (publicJWKStr && privateJWKStr) {
    const publicJWK = JSON.parse(publicJWKStr);
    const privateJWK = JSON.parse(privateJWKStr);

    const publicKey = await crypto.subtle.importKey('jwk', publicJWK, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['verify']);
    const privateKey = await crypto.subtle.importKey('jwk', privateJWK, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, true, ['sign']);

    return { publicKey, privateKey };
  }

  const keyPair = await generateRSAKeyPair();
  const exported = await exportRSAKeys(keyPair);
  await storeRSAKeys(kv, exported);
  return keyPair;
}

/**
 * Sign a JWT token
 */
export async function signJWT(
  payload: TokenPayload,
  privateKey: CryptoKey,
  expiresIn: string | number = ACCESS_TOKEN_EXPIRY,
  issuer: string = ISSUERS.LOGIN
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);

  const jwtPayload: jose.JWTPayload = {
    ...payload,
    iss: issuer,
    iat: now,
    nbf: now,
  };

  if (typeof expiresIn === 'number') {
    jwtPayload.exp = now + expiresIn;
  } else {
    // Parse expiry string like '2h', '30d'
    const match = expiresIn.match(/^(\d+)([smhd])$/);
    if (match) {
      const value = parseInt(match[1]!);
      const unit = match[2];
      const multipliers: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
      jwtPayload.exp = now + value * multipliers[unit!];
    } else {
      jwtPayload.exp = now + 7200; // default 2h
    }
  }

  return new jose.SignJWT(jwtPayload)
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .sign(privateKey);
}

/**
 * Verify and decode a JWT token
 */
export async function verifyJWT(
  token: string,
  publicKey: CryptoKey,
  expectedIssuer?: string
): Promise<jose.JWTPayload> {
  const { payload } = await jose.jwtVerify(token, publicKey, {
    issuer: expectedIssuer,
    algorithms: ['RS256'],
  });
  return payload;
}

/**
 * Decode JWT without verification (for inspection only)
 */
export function decodeJWT(token: string): jose.JWTPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const payload = JSON.parse(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/')));
    return payload;
  } catch {
    return null;
  }
}

/**
 * Issue the admin panel session cookie value.
 *
 * Mirrors upstream's generate_admin_claims(): a short-lived token with a fixed
 * subject rather than a user id, so it proves "an admin logged in recently"
 * without identifying any account.
 */
export async function createAdminSessionToken(
  privateKey: CryptoKey,
  expiresIn: number = ADMIN_SESSION_EXPIRY
): Promise<string> {
  return signJWT({ sub: ADMIN_SESSION_SUBJECT }, privateKey, expiresIn, ISSUERS.ADMIN);
}

/**
 * Verify an admin panel session cookie value.
 *
 * jose.jwtVerify already rejects a bad signature, a wrong issuer and an expired
 * token, so a resolved boolean is enough for callers to gate a request on.
 */
export async function verifyAdminSessionToken(
  token: string,
  publicKey: CryptoKey,
  expectedIssuer: string = ISSUERS.ADMIN
): Promise<boolean> {
  try {
    await verifyJWT(token, publicKey, expectedIssuer);
    return true;
  } catch {
    return false;
  }
}

/**
 * The claims a userVerificationToken carries.
 *
 * Upstream has one claim shape per method (src/auth/two_factor.rs), and each
 * method's token only parses as its own shape. Here one shape carries both,
 * with the method named, so the same functions serve every method.
 *
 * The address is called `emailAddress` rather than `email`, because `email` is
 * already a claim of the login token and means the account address there.
 */
export type TwoFactorClaims =
  | { method: 'authenticator'; key: string }
  | { method: 'email'; emailAddress: string | null };

/**
 * Issue the userVerificationToken a client returns when enabling or disabling
 * a two-factor method.
 *
 * It binds the request to one user and to the exact thing involved (the
 * secret, or the address), plus the state that thing was in, so a token
 * minted for another account, another key or another address is rejected.
 *
 * The token is short-lived: upstream gives it five minutes
 * (src/auth/two_factor.rs:116).
 */
export async function createTwoFactorAuthToken(
  userId: string,
  claims: TwoFactorClaims,
  enabled: boolean,
  privateKey: CryptoKey,
  issuer: string,
  expiresIn: number = TWO_FACTOR_AUTH_TOKEN_EXPIRY
): Promise<string> {
  return signJWT(
    { sub: userId, enabled, ...claims },
    privateKey,
    expiresIn,
    issuer
  );
}

/**
 * Verify a userVerificationToken and return its claims, or null if the token
 * is expired, signed by someone else, or issued to a different user, state or
 * method than the caller expects.
 *
 * The authenticator's secret is always compared, because the client always
 * knows it. The address of the email method is only compared when the method
 * is already on: while it is being set up, the client may be sending a code
 * to an address the token does not name yet. Upstream draws the same
 * distinction (src/auth/two_factor.rs:172, :188).
 */
export async function readTwoFactorAuthToken(
  token: string,
  userId: string,
  expected: TwoFactorClaims,
  enabled: boolean,
  publicKey: CryptoKey,
  issuer: string
): Promise<TwoFactorClaims | null> {
  try {
    const payload = await verifyJWT(token, publicKey, issuer);
    if (payload.sub !== userId || payload.enabled !== enabled) {
      return null;
    }

    if (expected.method === 'authenticator') {
      if (payload.method !== 'authenticator' || payload.key !== expected.key) return null;
      return { method: 'authenticator', key: payload.key as string };
    }

    if (payload.method !== 'email') return null;
    if (enabled && payload.emailAddress !== expected.emailAddress) return null;
    return { method: 'email', emailAddress: (payload.emailAddress as string | null) ?? null };
  } catch {
    return null;
  }
}

/**
 * Issue a "remember this device" token for one device of one user.
 *
 * The subject is the device rather than the user, so a token minted for one
 * browser proves nothing about any other device, and the owning user is carried
 * alongside it to bind the two together.
 */
export async function createTwoFactorRememberToken(
  deviceId: string,
  userId: string,
  privateKey: CryptoKey,
  issuer: string,
  expiresInDays: number = TWO_FACTOR_REMEMBER_DAYS
): Promise<string> {
  return signJWT(
    { sub: deviceId, user_uuid: userId },
    privateKey,
    expiresInDays * 24 * 60 * 60,
    issuer
  );
}

/**
 * Verify a "remember this device" token and check it was issued for this
 * device and this user. Returns false for a bad signature, a wrong issuer, an
 * expired or not-yet-valid token, or a mismatch on either binding.
 */
export async function verifyTwoFactorRememberToken(
  token: string,
  deviceId: string,
  userId: string,
  publicKey: CryptoKey,
  issuer: string
): Promise<boolean> {
  try {
    const payload = await verifyJWT(token, publicKey, issuer);
    return payload.sub === deviceId && payload.user_uuid === userId;
  } catch {
    return false;
  }
}

/**
 * Create a token pair (access + refresh)
 *
 * The security stamp is always part of the access token: it is what lets a
 * request be checked against the account, and a token without one cannot be
 * checked at all.
 */
export async function createTokenPair(
  user: { id: string; email: string; name?: string; premium?: boolean; email_verified?: boolean; security_stamp: string },
  privateKey: CryptoKey,
  issuer: string = ISSUERS.LOGIN,
  deviceId?: string
): Promise<JWTPair> {
  const accessToken = await signJWT(
    {
      sub: user.id,
      device: deviceId || null,
      email: user.email,
      name: user.name,
      premium: user.premium,
      email_verified: user.email_verified,
      security_stamp: user.security_stamp,
    },
    privateKey,
    ACCESS_TOKEN_EXPIRY,
    issuer
  );

  // The refresh token names the device, not the account: upstream's refresh
  // flow looks the device up by the token stored on it (src/auth.rs:1563), and
  // the device row is what ties the refreshed session to the account. Without
  // a device there is nothing to refresh, so the account id stands in and the
  // refresh attempt fails at the device lookup.
  const refreshToken = await signJWT(
    {
      sub: deviceId ?? user.id,
      user_uuid: user.id,
      email: user.email,
    },
    privateKey,
    REFRESH_TOKEN_EXPIRY_DESKTOP,
    issuer
  );

  return { accessToken, refreshToken };
}
