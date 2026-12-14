import type { Env } from './env';
import { unsupportedFeatureFlags } from './api/meta';

const rateLimitBindings = [
  'LOGIN_RATE_LIMITER',
  'UNAUTHENTICATED_RATE_LIMITER',
  'ADMIN_RATE_LIMITER',
] as const;

/** Workers has no separate startup hook, so this runs before the first request is served. */
export function validateConfig(env: Env): void {
  for (const name of rateLimitBindings) {
    if (typeof env[name]?.limit !== 'function') {
      throw new Error(`Missing rate limiting binding: ${name}`);
    }
  }

  // Upstream builds every invite and verification link from `DOMAIN` and
  // rejects a value that is not a usable origin (src/config.rs:1098). A URL
  // without a host would leave those links broken, so this fails loudly.
  if (!isValidOrigin(env.DOMAIN)) {
    throw new Error('DOMAIN must be an https URL with a host');
  }
}

/**
 * Report feature flags that are switched on but that this server does not
 * carry. Upstream logs the same warning at startup (src/config.rs:1185)
 * rather than silently dropping them.
 */
export function logUnsupportedFeatureFlags(env: Env): void {
  const unknown = unsupportedFeatureFlags(env.EXPERIMENTAL_CLIENT_FEATURE_FLAGS);
  if (unknown.length > 0) {
    console.warn(JSON.stringify({
      event: 'unsupported_feature_flags',
      flags: unknown,
      message: 'These EXPERIMENTAL_CLIENT_FEATURE_FLAGS are not supported and are ignored.',
    }));
  }
}

/** Whether a value parses as an https URL with a host. */
function isValidOrigin(domain: string | undefined): boolean {
  if (!domain) return false;
  try {
    const url = new URL(domain);
    return url.protocol === 'https:' && url.hostname !== '';
  } catch {
    return false;
  }
}

/** Upstream's `require_device_email`: the string "true" turns it on. */
export function requireDeviceEmail(env: Env): boolean {
  return env.REQUIRE_DEVICE_EMAIL === 'true';
}
