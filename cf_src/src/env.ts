export interface Env {
  DB: D1Database;
  R2: R2Bucket;
  KV: KVNamespace;
  NOTIFICATIONS: DurableObjectNamespace;
  /**
   * The Web Vault's static files, served from `./web-vault` by the assets
   * binding in wrangler.toml. Absent in a Worker deployed without assets (and
   * in tests that do not provide them), where the Web Vault routes answer 404.
   */
  ASSETS?: Fetcher;
  QUEUE: Queue;
  DOMAIN: string;
  ADMIN_TOKEN?: string;
  /** Resend API key. A Workers secret, set with `wrangler secret put`, never a plain var. */
  RESEND_API_KEY?: string;
  /** Envelope sender, e.g. "Vaultwarden <noreply@example.com>". */
  MAIL_FROM?: string;
  /**
   * Set to "true" to make a failed new-device login notification fail the
   * login. Off by default, where delivery is best-effort and never blocks.
   */
  REQUIRE_DEVICE_EMAIL?: string;
  /**
   * Comma-separated client feature flags to turn on. Only the names in
   * SUPPORTED_FEATURE_FLAGS are passed through; upstream validates against the
   * same list (src/config.rs:1567).
   */
  EXPERIMENTAL_CLIENT_FEATURE_FLAGS?: string;
  /** Whether registration is open. Upstream's SIGNUPS_ALLOWED, default true. */
  SIGNUPS_ALLOWED?: string;
  /** Upstream's SUPPRESS_ONBOARDING_INTERSTITIALS, default false. */
  SUPPRESS_ONBOARDING_INTERSTITIALS?: string;
  /** Where the Fill Assist rules feed lives. Upstream's FILL_ASSIST_RULES_URL. */
  FILL_ASSIST_RULES_URL?: string;
  /**
   * Upstream's USER_ATTACHMENT_LIMIT: how much attachment storage a user (or
   * an organization) may use, in kilobytes. Unset means no limit; "0" refuses
   * every upload.
   */
  USER_ATTACHMENT_LIMIT?: string;
  LOGIN_RATE_LIMITER: RateLimit;
  UNAUTHENTICATED_RATE_LIMITER: RateLimit;
  ADMIN_RATE_LIMITER: RateLimit;
}

import type { ciphers, usersOrganizations } from './db/schema';

export type Variables = {
  userId: string;
  userEmail: string;
  deviceId: string;
  clientType: string;
  clientVersion: string;
  orgId?: string;
  orgRole?: number;
  orgAccessAll?: boolean;
  /** The caller's membership row in the organization named by the route. */
  orgMembership?: typeof usersOrganizations.$inferSelect;
  cipher?: typeof ciphers.$inferSelect;
  /** Set by the administrative item routes, which authorize with organization-wide scope. */
  cipherAdminScope?: boolean;
  masterPasswordHash?: string;
  clientIp?: string;
  requestBody?: any;
};
