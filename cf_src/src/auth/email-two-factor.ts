/**
 * The email two-factor method's data, and the helpers that go with it.
 *
 * Upstream stores this as JSON in the twofactor row's `data` column
 * (src/api/core/two_factor/email.rs:330), and the same shape is used here.
 */
import { constantTimeStringEqual } from '../util';

/** Upstream's EMAIL_TOKEN_SIZE default. */
export const EMAIL_TOKEN_SIZE = 6;

/** Upstream's EMAIL_EXPIRATION_TIME default, in seconds. */
export const EMAIL_TOKEN_EXPIRATION_SECONDS = 600;

/** Upstream's EMAIL_ATTEMPTS_LIMIT default. */
export const EMAIL_TOKEN_ATTEMPTS_LIMIT = 3;

/**
 * What the twofactor row holds for the email method.
 *
 * `lastToken` is null once the code has been used or thrown away, so a code
 * cannot be presented twice.
 */
export interface EmailTokenData {
  /** Where the code is sent. Can differ from the account address. */
  email: string;
  /** The code that was issued and has not been entered yet. */
  lastToken: string | null;
  /** When the code was issued, in UNIX seconds. */
  tokenSent: number;
  /** How many times the current code has been entered wrongly. */
  attempts: number;
}

/** A fresh record, with a code that has just been issued. */
export function newEmailTokenData(email: string, token: string | null, now: number): EmailTokenData {
  return { email, lastToken: token, tokenSent: now, attempts: 0 };
}

/** Replace the code, as when a new one is sent. */
export function setEmailToken(data: EmailTokenData, token: string, now: number): EmailTokenData {
  return { ...data, lastToken: token, tokenSent: now };
}

/** Throw the code away, as after it was used or too many wrong tries. */
export function resetEmailToken(data: EmailTokenData): EmailTokenData {
  return { ...data, lastToken: null, attempts: 0 };
}

/** Count one more wrong attempt. */
export function addEmailTokenAttempt(data: EmailTokenData): EmailTokenData {
  return { ...data, attempts: data.attempts + 1 };
}

/**
 * Read the record back out of the row.
 *
 * A row whose data is not readable is treated as having no code, rather than
 * bringing the request down.
 */
export function parseEmailTokenData(raw: string | null | undefined): EmailTokenData | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<EmailTokenData>;
    if (typeof parsed.email !== 'string') return null;
    return {
      email: parsed.email,
      lastToken: typeof parsed.lastToken === 'string' ? parsed.lastToken : null,
      tokenSent: typeof parsed.tokenSent === 'number' ? parsed.tokenSent : 0,
      attempts: typeof parsed.attempts === 'number' ? parsed.attempts : 0,
    };
  } catch {
    return null;
  }
}

/** The record, as it is stored in the row. */
export function serializeEmailTokenData(data: EmailTokenData): string {
  return JSON.stringify(data);
}

/**
 * Whether a code matches the one that was issued.
 *
 * The comparison is in constant time, so the time it takes says nothing
 * about how much of the code was right.
 */
export function emailTokenMatches(issued: string, submitted: string): boolean {
  return constantTimeStringEqual(issued, submitted);
}

/**
 * A numeric code of the given length.
 *
 * The digits are drawn with rejection sampling rather than by taking a random
 * byte modulo ten, which would make the digit 0 more likely than the others
 * and leave the code slightly weaker than it looks.
 */
export function generateEmailToken(length: number = EMAIL_TOKEN_SIZE): string {
  const digits = '0123456789';
  const limit = Math.floor(256 / digits.length) * digits.length;

  let token = '';
  while (token.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length));
    for (const byte of bytes) {
      // Anything at or above the limit would skew the distribution, so it is
      // thrown away and a new byte drawn.
      if (byte >= limit) continue;
      token += digits[byte % digits.length];
      if (token.length === length) break;
    }
  }
  return token;
}

/**
 * Hide most of an address, so a client can show which address a code was
 * sent to without learning it in full.
 *
 * Upstream keeps the first two characters of the name part when there are
 * more than three, and replaces the rest with asterisks
 * (src/api/core/two_factor/email.rs:391).
 */
export function obscureEmail(email: string): string {
  const at = email.lastIndexOf('@');
  if (at < 0) {
    // Without an "@" there is no address to obscure, so the whole string is
    // hidden.
    return '*'.repeat([...email].length);
  }

  const name = email.slice(0, at);
  const domain = email.slice(at + 1);

  const characters = [...name];
  const keep = characters.length > 3 ? 2 : 0;
  const kept = characters.slice(0, keep).join('');
  const hidden = '*'.repeat(characters.length - keep);

  return `${kept}${hidden}@${domain}`;
}
