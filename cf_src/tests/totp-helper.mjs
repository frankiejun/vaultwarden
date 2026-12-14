// A reference TOTP implementation for the tests, so they generate codes the way
// a real authenticator app would instead of trusting src/auth/totp.ts to grade
// itself. Base32 and HOTP are deliberately written out rather than imported.
import { createHmac, randomBytes } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(encoded) {
  const normalized = encoded.toUpperCase().replace(/[\s=]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error(`invalid base32 character: ${char}`);
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** HOTP with the same parameters the worker uses: HMAC-SHA1, 6 digits. */
export function hotp(secret, counter, digits = 6) {
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(BigInt(counter));
  const digest = new Uint8Array(createHmac('sha1', Buffer.from(secret)).update(counterBuffer).digest());

  const offset = digest[19] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, '0');
}

/** The code in effect at a given UNIX timestamp, 30 second step. */
export function totp(secretBase32, timestampSeconds, step = 30, drift = 0) {
  const step_ = Math.floor(timestampSeconds / step) + drift;
  return hotp(base32Decode(secretBase32), step_);
}

export function randomSecret() {
  return base32Encode(new Uint8Array(randomBytes(20)));
}