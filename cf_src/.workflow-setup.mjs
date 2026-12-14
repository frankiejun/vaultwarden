export const meta = {
  name: 'setup-cf-src-project',
  description: 'Initialize the Cloudflare Workers project structure with Hono, Drizzle ORM, and D1',
  phases: [
    { title: 'Foundation', detail: 'Create project structure and core files' },
    { title: 'Database', detail: 'Create Drizzle schema and migrations' },
    { title: 'Auth', detail: 'Create JWT and crypto modules' },
    { title: 'API Routes', detail: 'Create core API route handlers' },
  ],
}

phase('Foundation')

// Step 1: Create project config files
await agent('Create the following files at /Volumes/data/git/vaultwarden/cf_src/:

1. package.json:
{
  "name": "vaultwarden-cf",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "scripts": {
    "dev": "wrangler dev",
    "deploy": "wrangler deploy",
    "db:init": "wrangler d1 migrations apply vaultwarden-db",
    "db:generate": "drizzle-kit generate",
    "db:studio": "drizzle-kit studio"
  },
  "dependencies": {
    "hono": "^4.4.0",
    "drizzle-orm": "^0.31.0",
    "jose": "^5.4.0"
  },
  "devDependencies": {
    "@cloudflare/workers-types": "^4.20240620.0",
    "typescript": "^5.5.0",
    "wrangler": "^3.60.0",
    "drizzle-kit": "^0.22.0"
  }
}

2. tsconfig.json - strict TypeScript, ESNext target, bundler moduleResolution, include src/

3. wrangler.toml:
name = "vaultwarden"
main = "src/index.ts"
compatibility_date = "2026-06-02"
compatibility_flags = ["nodejs_compat"]

[vars]
DOMAIN = "https://vault.example.com"

[[d1_databases]]
binding = "DB"
database_name = "vaultwarden-db"
database_id = "placeholder"

[[r2_buckets]]
binding = "R2"
bucket_name = "vaultwarden-storage"

[[kv_namespaces]]
binding = "KV"
id = "placeholder"

[[durable_objects.bindings]]
name = "NOTIFICATIONS"
class_name = "NotificationDO"

[[migrations]]
tag = "v1"
new_classes = ["NotificationDO"]

[triggers]
crons = ["0 * * * *", "0 0 * * *"]

4. drizzle.config.ts - Drizzle Kit config for D1

Write each file completely.', {phase: 'Foundation', label: 'project-config', isolation: 'worktree'})

phase('Database')

// Step 2: Create database schema
await agent('Create /Volumes/data/git/vaultwarden/cf_src/src/db/schema.ts with the complete Drizzle ORM schema for ALL Vaultwarden tables using drizzle-orm/sqlite-core.

The schema must include ALL of these tables with ALL their columns matching the Vaultwarden database exactly:

TABLES:
1. users - id (text pk), email (text), name (text), password_hash (text), salt (blob), password_iterations (integer), client_kdf_type (integer default 0), client_kdf_iter (integer default 600000), client_kdf_memory (integer), client_kdf_parallelism (integer), akey (text), private_key (text), public_key (text), security_stamp (text), master_password_hint (text), email_verified (integer default 0), email_verified_at (integer), failed_login_attempts (integer default 0), last_failed_login (integer), requires_password_change (integer default 0), force_password_change (integer default 0), last_password_change (integer), created_at (integer), updated_at (integer), avatar (text), api_key (text), api_key_timestamp (integer), premium (integer default 0), premium_expiration (integer), max_premium_storage (real), max_storage_gb (integer default 0), verification_at (integer), rotated_at (integer), deleted_at (integer)

2. devices - id (text pk), user_id (text not null), name (text), type (integer), identifier (text), refresh_token (text), token (text), push_token (text), created_at (integer), updated_at (integer)

3. ciphers - id (text pk), user_id (text), organization_id (text), type (integer not null), name (text), notes (text), fields (text), login (text), card (text), identity (text), secure_note (text), favorite (integer default 0), edit (integer default 1), view_password (integer default 1), revision_date (integer), deleted_date (integer), attachments (text), creation_date (integer), reprompt (integer default 0), key (text), collection_ids (text)

4. folders - id (text pk), user_id (text not null), name (text), created_at (integer), updated_at (integer)

5. organizations - id (text pk), name (text not null), billing_email (text), business_name (text), identifier (text), enabled (integer default 1), created_at (integer), updated_at (integer), use_groups (integer default 0), use_directory (integer default 0), use_events (integer default 0), use_totp (integer default 1), use_policies (integer default 0), use_secrets_manager (integer default 0), max_collections (integer), max_storage (integer), seats (integer), plan (text), key (text), private_key (text)

6. users_organizations - id (text pk), user_id (text not null), organization_id (text not null), access_all (integer default 0), access_secret_manager (integer default 0), key (text), type (integer not null), status (integer not null), enabled (integer default 1), confirmed (integer default 1), created_at (integer), updated_at (integer), has_password (integer default 1)

7. collections - id (text pk), org_id (text not null), name (text), external_id (text), created_at (integer), updated_at (integer)

8. ciphers_collections - cipher_id (text not null), collection_id (text not null), read_only (integer default 0), hide_passwords (integer default 0) - composite pk

9. folders_ciphers - folder_id (text not null), cipher_id (text not null) - composite pk

10. collections_groups - collection_id (text not null), group_id (text not null), read_only (integer default 0), hide_passwords (integer default 0) - composite pk

11. groups - id (text pk), org_id (text not null), name (text), access_all (integer default 0), external_id (text), created_at (integer), updated_at (integer)

12. groups_users - group_id (text not null), user_id (text not null) - composite pk

13. twofactor - uuid (text pk), user_id (text not null), name (text), type (integer not null), enabled (integer default 1), data (text), created_at (integer), updated_at (integer)

14. twofactor_incomplete - uuid (text pk), user_id (text not null), email (text not null), device_identifier (text not null), ip_address (text not null), created_at (integer)

15. twofactor_duo_ctx - id (text pk), user_id (text not null), context (text not null), created_at (integer)

16. event - uuid (text pk), message (text), user_id (text), organization_id (text), cipher_id (text), collection_id (text), policy_id (text), group_id (text), emergency_access_id (text), device_id (text), atype (integer not null), item_type (integer), multiply (integer default 1), date (integer not null), ip_address (text)

17. sends - uuid (text pk), user_id (text not null), organization_id (text), type (integer not null), name (text), notes (text), data (text), key (text), text (text), file (text), deleter_id (text), deletion_date (integer), expiration_date (integer), expired (integer default 0), hide_email (integer default 0), access_count (integer default 0), max_access_count (integer), creation_date (integer), revision_date (integer)

18. attachments - id (text pk), cipher_id (text not null), user_id (text not null), organization_id (text), name (text not null), size (integer not null), type (text), created_at (integer)

19. invitations - email (text pk), organization_id (text not null), inviter_id (text not null), confirmed (integer default 1), created_at (integer), updated_at (integer)

20. emergency_access - id (text pk), grantor_id (text not null), grantee_id (text), email (text), key_encrypted (text), status (integer not null), type (integer not null), wait_time_days (integer default 0), creation_date (integer), updated_at (integer), last_notification_date (integer), request_date (integer), response_date (integer), view_count (integer default 0)

21. org_policies - uuid (text pk), org_id (text not null), atype (integer not null), data (text), enabled (integer default 1), created_at (integer), updated_at (integer)

22. organization_api_key - id (text pk), org_id (text not null), name (text not null), key (text not null), access_service (integer not null), enabled (integer default 1), created_at (integer), refreshed_at (integer)

23. favorites - user_id (text not null), cipher_id (text not null) - composite pk

24. archives - id (text pk), user_id (text), data (text), created_at (integer)

25. auth_requests - id (text pk), user_id (text), email (text), request_email (text), public_key (text), access_code (text), request_ip (text), created_at (integer), request_device_identifier (text), auth_request_type (integer), approved (integer), approval_date (integer), response (text), key (text), master_password_hash (text)

26. sso_auth - id (text pk), user_id (text), email (text not null), sso_organization_id (text), sso_config_id (text), provider_subject (text not null), access_code (text not null), request_ip (text), created_at (integer), deleted_at (integer)

27. sso_users - id (text pk), user_id (text), sso_config_id (text), external_id (text), creation_date (integer), revision_date (integer)

Also create /Volumes/data/git/vaultwarden/cf_src/src/db/index.ts that exports a function to get a drizzle instance from a D1Database binding:

import { drizzle } from "drizzle-orm/d1";
import * as schema from "./schema";

export function getDb(env: { DB: D1Database }) {
  return drizzle(env.DB, { schema });
}

Write complete, working code with proper imports.', {phase: 'Database', label: 'drizzle-schema', isolation: 'worktree'})

phase('Auth')

// Step 3: Create auth modules
await agent('Create these authentication files for the Vaultwarden Cloudflare Workers port at /Volumes/data/git/vaultwarden/cf_src/src/auth/:

1. crypto.ts - Password hashing using WebCrypto SubtleCrypto API:
- hashPassword(password: string, salt: Uint8Array, iterations: number): Promise<ArrayBuffer> - PBKDF2-HMAC-SHA256
- verifyPassword(password: string, salt: Uint8Array, storedHash: ArrayBuffer, iterations: number): Promise<boolean> - constant-time comparison
- generateSalt(): Uint8Array - 64 random bytes
- DEFAULT_ITERATIONS = 600000
- MIN_ITERATIONS = 100000

2. jwt.ts - JWT implementation using jose library:
- generateRSAKeyPair(): Promise<CryptoKeyPair> - RSA-2048 for RS256
- signJWT(payload, privateKey, expiresIn): Promise<string>
- verifyJWT(token, publicKey): Promise<TokenPayload>
- Key storage: store/fetch keys from KV namespace
- Token types with different issuers:
  - "https://vaultwarden.com" - login token
  - "https://vaultwarden.com/admin" - admin token
  - "https://vaultwarden.com/send" - send access token
  - "https://vaultwarden.com/org-api-key" - organization API key
  - "https://vaultwarden.com/file-download" - file download
  - "https://vaultwarden.com/emergency-access-invite" - emergency access
  - "https://vaultwarden.com/registration-verification" - registration
  - "https://vaultwarden.com/two-factor-remember" - 2FA remember
- TokenPayload interface with sub, email, name, premium, verified, etc.
- Access token default: 2 hours
- Refresh token default: 30 days (desktop), 90 days (mobile)
- SECURITY_STAMP_KEY constant for key rotation

3. guards.ts - Hono middleware for authentication:
- authMiddleware() - validates Bearer token, attaches user/device to context
- adminMiddleware() - requires admin role
- orgMemberMiddleware(roles?) - requires organization membership
- ownerMiddleware() - requires owner role
- managerMiddleware() - requires manager+ role
- secureMiddleware() - validates master password or OTP for sensitive actions
- rateLimitMiddleware(config) - IP-based rate limiting using in-memory Map
- Use Hono context variables to pass authenticated user/device

4. index.ts - barrel export

Write complete, production-ready TypeScript code with proper error handling. Use hono/context for passing auth data. All crypto must use WebCrypto API (available in Workers).', {phase: 'Auth', label: 'auth-modules', isolation: 'worktree'})

phase('API Routes')

// Step 4: Create core API routes
await agent('Create the core API route files for the Vaultwarden Cloudflare Workers port at /Volumes/data/git/vaultwarden/cf_src/src/api/:

1. identity.ts - Hono router for /identity/connect/* (authentication):
- POST /identity/connect/token with grant_type=password (master password login)
- POST /identity/connect/token with grant_type=refresh_token
- POST /identity/connect/token with grant_type=client_credentials
- POST /identity/connect/token with grant_type=authorization_code (SSO)
- POST /identity/connect/prelogin - returns KDF parameters for the user
- POST /identity/connect/register - user registration
- Return format must match Bitwarden client expectations:
  - access_token, expires_in, token_type, refresh_token, Key (MasterKeyEncryptedUserKey), PrivateKey, Kdf, KdfIterations, KdfMemory, KdfParallelism

2. accounts.ts - Hono router for /api/accounts/*:
- GET /api/accounts/profile
- PUT /api/accounts/profile
- PUT /api/accounts/avatar
- GET /api/accounts/keys
- POST /api/accounts/keys
- POST /api/accounts/password
- POST /api/accounts/kdf
- POST /api/accounts/rotatekey
- POST /api/accounts/email
- POST /api/accounts/verify-email
- POST /api/accounts/delete
- POST /api/accounts/password-hint
- GET /api/accounts/known-devices
- GET /api/accounts/device
- GET /api/accounts/prelogin

3. ciphers.ts - Hono router for /api/ciphers/*:
- GET /api/ciphers - list all
- POST /api/ciphers - create
- GET /api/ciphers/{id} - get one
- PUT /api/ciphers/{id} - update
- DELETE /api/ciphers/{id} - soft delete
- PUT /api/ciphers/{id}/delete - delete many
- PUT /api/ciphers/{id}/share - share with org
- PUT /api/ciphers/{id}/collections - manage collections
- POST /api/ciphers/import - import (accepts large JSON body)
- GET /api/ciphers/export - export
- PUT /api/ciphers/{id}/favorite
- PUT /api/ciphers/{id}/archive
- PUT /api/ciphers/{id}/restore
- DELETE /api/ciphers/purge - purge trash

4. organizations.ts - Hono router for /api/organizations/*:
- CRUD for organizations
- Member management (invite, confirm, revoke, restore)
- Collection management
- Group management
- Policy management
- API key management

5. sends.ts - Hono router for /api/sends/*:
- CRUD for sends
- Access/download endpoints (public)
- Password management

6. folders.ts - Hono router for /api/folders/*:
- CRUD for folders

7. notifications.ts - WebSocket notification handling via Durable Objects

8. admin.ts - Hono router for /admin/*:
- Login page
- User management
- Organization management
- Settings management
- Diagnostics

9. icons.ts - Hono router for /icons/*:
- Favicon fetching service

10. web.ts - Hono router for web vault static files

Each file should:
- Export a Hono router
- Use proper TypeScript types
- Import auth middleware from ../auth/
- Import database helpers from ../db/
- Return responses matching Bitwarden API format
- Include proper error handling
- Use Hono context for request/response

Write complete implementations, not stubs. Every endpoint should have real logic.', {phase: 'API Routes', label: 'api-routes', isolation: 'worktree'})
