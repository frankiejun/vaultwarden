/**
 * TOTP (RFC 6238) built on HOTP (RFC 4226) for authenticator-app 2FA.
 *
 * Parameters follow upstream vaultwarden (src/api/core/two_factor/authenticator.rs):
 * HMAC-SHA1, 6 digits, a 30 second time step, and a ±1 step tolerance window so
 * a code generated just across a step boundary still authenticates.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SECRET_BYTES = 20;
const DIGITS = 6;
const TIME_STEP_SECONDS = 30;
/** Steps either side of the current one that are still accepted. */
export const TOTP_DRIFT_STEPS = 1;

/**
 * Encode bytes as base32 without padding, the form authenticator apps expect
 * when the secret is entered by hand or rendered as a QR code.
 */
export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  // A trailing partial group still carries meaningful high bits.
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

/**
 * Decode a base32 secret. Accepts lowercase, spaces and '=' padding, since
 * clients commonly send the secret back in a normalized form.
 */
export function base32Decode(encoded: string): Uint8Array {
  const normalized = encoded.toUpperCase().replace(/[\s=]/g, '');

  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) {
      throw new Error('Invalid base32 character');
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

/** Whether a base32 string decodes to exactly the 20-byte secret length. */
export function isValidSecret(encoded: string): boolean {
  try {
    return base32Decode(encoded).length === SECRET_BYTES;
  } catch {
    return false;
  }
}

/** A fresh 20-byte secret, base32 encoded. */
export function generateSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(SECRET_BYTES)));
}

/**
 * The otpauth:// URI an authenticator app consumes as a QR code.
 * Parameters mirror what upstream's clients build: issuer, account name, SHA1,
 * 6 digits and a 30 second period.
 */
export function otpauthUri(secret: string, account: string, issuer: string): string {
  const label = `${issuer}:${account}`;
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(DIGITS),
    period: String(TIME_STEP_SECONDS),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

/** HMAC-SHA1 over `message`, truncated to `length` bytes. */
async function hmacSha1(key: Uint8Array, message: Uint8Array, length: number): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
  return new Uint8Array(signature, 0, length);
}

/**
 * RFC 4226 HOTP: an HMAC-derived truncated code, returned as `digits` characters.
 */
export async function hotp(secret: Uint8Array, counter: number, digits: number = DIGITS): Promise<string> {
  const counterBuffer = new ArrayBuffer(8);
  const counterView = new DataView(counterBuffer);
  // Big-endian 64-bit counter; the high word is 0 for any realistic time step.
  counterView.setUint32(0, Math.floor(counter / 2 ** 32));
  counterView.setUint32(4, counter >>> 0);

  const digest = await hmacSha1(secret, new Uint8Array(counterBuffer), 20);

  // Dynamic truncation: the low nibble of the last byte selects a 4-byte slice.
  const offset = digest[19]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);

  return String(binary % 10 ** digits).padStart(digits, '0');
}

/** The time step (counter) in effect at a given UNIX timestamp. */
function timeStep(timestampSeconds: number): number {
  return Math.floor(timestampSeconds / TIME_STEP_SECONDS);
}

export interface TotpCheck {
  valid: boolean;
  /** The time step that matched, for replay tracking. Only set when valid. */
  timeStep?: number;
  /** How far the matching step was from the current one; 0 means no drift. */
  driftSteps?: number;
}

/**
 * Check a TOTP code, accepting the window `-drift..=drift` around the current
 * step. Reports which step matched so the caller can record it as `last_used`
 * and reject a later attempt to reuse a step that has already been consumed.
 */
export async function verifyTotp(
  secret: string,
  code: string,
  timestampSeconds: number,
  driftSteps: number = TOTP_DRIFT_STEPS
): Promise<TotpCheck> {
  if (!/^\d+$/.test(code)) {
    return { valid: false };
  }

  let decoded: Uint8Array;
  try {
    decoded = base32Decode(secret);
  } catch {
    return { valid: false };
  }

  const current = timeStep(timestampSeconds);
  // Backwards, current, then forwards — upstream's `-steps..=steps` order.
  // The first match wins, so a code that would satisfy more than one step in
  // the window is bound to the earliest one and cannot be replayed later.
  for (let drift = -driftSteps; drift <= driftSteps; drift++) {
    const step = current + drift;
    const generated = await hotp(decoded, step);
    if (generated === code) {
      return { valid: true, timeStep: step, driftSteps: Math.abs(drift) };
    }
  }

  return { valid: false };
}