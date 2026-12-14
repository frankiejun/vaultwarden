/**
 * The unauthenticated API metadata endpoints: `/api/config`, `/api/now` and
 * `/api/version`.
 *
 * These are what a client asks for first. `/api/config` is how it learns where
 * this server's vault, API, identity and notification endpoints live, which
 * server version it is speaking to, and what feature flags to turn on. The
 * shape matches upstream's (src/api/core/mod.rs:203); the values describe this
 * deployment rather than a stock Vaultwarden.
 */
import { Hono } from 'hono';
import { Env } from '../env';
import { formatDateMicros } from '../util';

/** The server version reported to clients (`data/version.json` in upstream). */
const SERVER_VERSION = '1.0.0';
const API_VERSION = '2026.6.0';

/**
 * The client feature flags this server can carry, copied from upstream's
 * SUPPORTED_FEATURE_FLAGS (src/config.rs:1567).
 *
 * A flag is passed on only when it is on this list. Upstream does the same:
 * a name it does not know is logged and ignored, so a typo never silently
 * turns on something the client cannot use.
 */
export const SUPPORTED_FEATURE_FLAGS: readonly string[] = [
  // Auth Team
  'pm-5594-safari-account-switching',
  'pm-32413-multi-client-password-management',
  // Autofill Team
  'undetermined-cipher-scenario-logic',
  'enable-basic-auth-response',
  'fill-assist-targeting-rules',
  'ssh-agent-v2',
  'windows-desktop-autotype',
  'windows-desktop-autotype-ga',
  // Key Management Team
  'innovation-sprint-shared-unlock-part-2',
  'biometrics-sdk-ipc',
  'windows-native-credential-sync',
  'macos-native-credential-sync',
  'enable-account-encryption-v2-jit-password-registration',
  'pm-27278-v2-password-registration',
  // Mobile Team
  'pm-34171-card-scanner',
  // Platform Team
  'pm-30529-webauthn-related-origins',
  'content-script-ipc-channel-framework',
  // Tools Team: read by the clients up to 2026.10 and by the Android and iOS apps
  'pm-31885-send-controls',
  // Vault Team
  'pm-32009-new-item-types',
  'pm-20558-migrate-myvault-to-myitems',
  'pm-35928-premium-user-health-reports',
];

/** The `featureStates` map for a comma-separated flag list (upstream's parser). */
export function parseFeatureFlags(configured: string | undefined): Record<string, boolean> {
  const states: Record<string, boolean> = {};
  for (const name of (configured ?? '').split(',')) {
    const flag = name.trim();
    if (flag && SUPPORTED_FEATURE_FLAGS.includes(flag)) states[flag] = true;
  }
  // Always on, as upstream forces it (src/api/core/mod.rs:214).
  states['pm-19148-innovation-archive'] = true;
  return states;
}

/** The feature flags that are on and this server does not recognize. */
export function unsupportedFeatureFlags(configured: string | undefined): string[] {
  return [...new Set((configured ?? '').split(',').map((name) => name.trim()))]
    .filter((flag) => flag && !SUPPORTED_FEATURE_FLAGS.includes(flag));
}

/** The scheme and host of a configured domain, without a trailing slash. */
function domainOrigin(domain: string): string {
  try {
    return new URL(domain).origin;
  } catch {
    return domain.replace(/\/$/, '');
  }
}

/** Whether signups are open. `SIGNUPS_ALLOWED` defaults to on, like upstream. */
export function signupsAllowed(env: Env): boolean {
  return env.SIGNUPS_ALLOWED !== 'false';
}

/** The `GET /api/config` response. */
export function configResponse(env: Env): Record<string, unknown> {
  const domain = domainOrigin(env.DOMAIN);
  return {
    version: API_VERSION,
    gitHash: null,
    server: {
      name: 'Vaultwarden',
      url: 'https://github.com/dani-garcia/vaultwarden',
    },
    settings: {
      disableUserRegistration: !signupsAllowed(env),
      suppressOnboardingInterstitials: env.SUPPRESS_ONBOARDING_INTERSTITIALS === 'true',
    },
    environment: {
      vault: domain,
      api: `${domain}/api`,
      identity: `${domain}/identity`,
      notifications: `${domain}/notifications`,
      sso: '',
      cloudRegion: null,
      fillAssistRules: env.FILL_ASSIST_RULES_URL || 'https://fillassist.bitwarden.com',
    },
    // Bitwarden uses this to say which push service a self-hosted server uses;
    // 0 is none.
    push: {
      pushTechnology: 0,
      vapidPublicKey: null,
    },
    featureStates: parseFeatureFlags(env.EXPERIMENTAL_CLIENT_FEATURE_FLAGS),
    // No extra connection steps are required of the clients.
    communication: null,
    object: 'config',
  };
}

const metaRouter = new Hono<{ Bindings: Env }>();

metaRouter.get('/config', (c) => c.json(configResponse(c.env)));

metaRouter.get('/now', (c) => c.json(formatDateMicros(Math.floor(Date.now() / 1000))));

metaRouter.get('/version', (c) => c.json(SERVER_VERSION));

export default metaRouter;
