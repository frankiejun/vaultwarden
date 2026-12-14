import { loadOrCreateRSAKeys, verifyAdminSessionToken, ISSUERS } from './auth/jwt';

/**
 * Workers terminates requests at the edge, so cf-connecting-ip is set by Cloudflare.
 * X-Forwarded-For is intentionally not trusted: this deployment has no multi-hop
 * proxy configuration, and accepting it here would let clients choose their rate-limit key.
 */
export function getClientIp(c: { req: { header: (name: string) => string | undefined } }): string {
  return c.req.header('cf-connecting-ip')?.trim() || 'unknown';
}

/**
 * Whether the request reached the Worker over https. Cloudflare terminates TLS
 * at the edge, so the URL scheme is the authoritative signal; a plain http
 * origin means local development, where a Secure cookie would never be stored.
 */
export function isHttpsRequest(c: { req: { url: string } }): boolean {
  return new URL(c.req.url).protocol === 'https:';
}

/** Uppercase the first character, as upstream does for the device name in mail. */
export function upcaseFirst(value: string): string {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

/**
 * A UNIX timestamp in the format the API writes dates, with microseconds.
 *
 * Upstream's `format_date` (src/util.rs:520) renders RFC 3339 with six digits
 * of a second and a `Z`. The clients parse that shape.
 */
export function formatDateMicros(seconds: number | null | undefined): string | null {
  if (seconds === null || seconds === undefined) return null;
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return null;
  // Take the whole-second part, then append exactly six fractional digits.
  const iso = date.toISOString().replace(/\.\d{3}Z$/, 'Z');
  return `${iso.slice(0, -1)}.000000Z`;
}

/**
 * Compare two session tokens in constant time. Upstream compares the remember
 * token with crypto::ct_eq before verifying it, so a mismatch does not leak how
 * much of a submitted token was right.
 */
export function constantTimeStringEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(a);
  const right = encoder.encode(b);

  // Lengths differ, so there is no shared prefix length to compare over; the
  // comparison below would report false anyway, but bailing out early here keeps
  // the loop simple without leaking more than the length already did.
  if (left.length !== right.length) return false;

  let diff = 0;
  for (let i = 0; i < left.length; i++) {
    diff |= left[i]! ^ right[i]!;
  }
  return diff === 0;
}

/**
 * Serialize the VW_ADMIN admin-session cookie for a Set-Cookie header.
 *
 * HttpOnly keeps the JWT out of reach of page scripts and SameSite=Strict stops
 * it riding along on cross-site requests, matching upstream's cookie flags
 * (src/api/admin.rs). Secure is only set when the request itself arrived over
 * https, so http://localhost development does not ship a cookie the browser
 * would refuse to store.
 */
export function adminSessionCookie(token: string, maxAgeSeconds: number, isHttps: boolean, path = '/admin'): string {
  const parts = [
    `VW_ADMIN=${token}`,
    `Path=${path}`,
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
    'SameSite=Strict',
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

/**
 * Validate the VW_ADMIN admin-session cookie.
 *
 * The cookie holds a short-lived RS256 JWT issued by /admin/login, so it is
 * authenticated by verifying the signature and expiry rather than by comparing
 * it to ADMIN_TOKEN. Returns false for any reason the cookie is not a valid
 * admin session: absent header, missing or empty cookie value, malformed token,
 * bad signature, wrong issuer, or expired.
 *
 * Shared by the inline admin page and the admin API router so both agree on
 * every cookie without re-deriving the check.
 */
export async function isValidAdminCookie(
  cookieHeader: string | undefined,
  env: { KV: KVNamespace }
): Promise<boolean> {
  const sessionToken = cookieHeader?.match(/VW_ADMIN=([^;]+)/)?.[1];
  if (!sessionToken) return false;

  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return verifyAdminSessionToken(sessionToken, keyPair.publicKey, ISSUERS.ADMIN);
}
