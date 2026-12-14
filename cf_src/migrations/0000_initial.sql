-- Vaultwarden Cloudflare Workers - Initial Schema Migration
-- This creates all tables matching the Vaultwarden database schema

-- Users table
CREATE TABLE IF NOT EXISTS users (
  id TEXT NOT NULL PRIMARY KEY,
  email TEXT,
  name TEXT,
  -- The master password hash the server stores. It is a second hash of the
  -- hash the client sent, in the form
  -- `$s2$<iterations>$<base64 salt>$<base64 digest>`, so the salt and the
  -- iteration count travel with it. Upstream keeps the salt and the count in
  -- their own columns; here they are part of the value.
  password_hash TEXT,
  -- How many PBKDF2 iterations the server applied to produce password_hash.
  -- This is the server's own count for its second hash, not the client's KDF;
  -- the client's settings live in the client_kdf_* columns.
  password_iterations INTEGER DEFAULT 100000,
  client_kdf_type INTEGER DEFAULT 0,
  client_kdf_iter INTEGER DEFAULT 600000,
  client_kdf_memory INTEGER,
  client_kdf_parallelism INTEGER,
  akey TEXT,
  private_key TEXT,
  public_key TEXT,
  security_stamp TEXT,
  master_password_hint TEXT,
  email_verified INTEGER DEFAULT 0,
  email_verified_at INTEGER,
  failed_login_attempts INTEGER DEFAULT 0,
  last_failed_login INTEGER,
  requires_password_change INTEGER DEFAULT 0,
  force_password_change INTEGER DEFAULT 0,
  last_password_change INTEGER,
  created_at INTEGER,
  updated_at INTEGER,
  avatar TEXT,
  api_key TEXT,
  api_key_timestamp INTEGER,
  premium INTEGER DEFAULT 0,
  premium_expiration INTEGER,
  max_premium_storage REAL,
  max_storage_gb INTEGER DEFAULT 0,
  verification_at INTEGER,
  rotated_at INTEGER,
  -- The user's own equivalent-domain groups and the global groups they have
  -- excluded, both stored as JSON arrays like upstream
  -- (src/db/models/user.rs:62). sync and /settings/domains read them.
  equivalent_domains TEXT NOT NULL DEFAULT '[]',
  excluded_globals TEXT NOT NULL DEFAULT '[]',
  -- The avatar color the clients show for the account, nullable like upstream.
  avatar_color TEXT,
  -- The recovery code, used when every other second factor is out of reach.
  -- Upstream stores it here too (src/db/models/user.rs:57); it is set when a
  -- second factor is enabled and cleared once it has been used.
  totp_recover TEXT,
  -- Upstream adds this in migrations/sqlite/2020-11-30-224000_add_user_enabled/up.sql
  -- as `ALTER TABLE users ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT 1`, and
  -- src/db/models/user.rs exposes it as `pub enabled: bool`. The application
  -- reads it: identity.ts rejects suspended accounts and admin.ts lists and
  -- updates it. SQLite stores booleans as integers, hence INTEGER.
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_api_key ON users(api_key);

-- Devices table
CREATE TABLE IF NOT EXISTS devices (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT,
  type INTEGER,
  identifier TEXT,
  refresh_token TEXT,
  token TEXT,
  push_token TEXT,
  -- Upstream stores the device's "remember this device" 2FA opt-in on the
  -- device row itself (src/db/schema.rs `twofactor_remember -> Nullable<Text>`),
  -- holding a JWT that lets that one device skip the second factor until it
  -- expires. Nullable, and with no default: a device starts out with no token.
  twofactor_remember TEXT,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_devices_identifier ON devices(identifier);
CREATE INDEX IF NOT EXISTS idx_devices_refresh_token ON devices(refresh_token);

-- Ciphers table (vault items)
-- Ciphers table (vault items)
--
-- The content of every kind of item lives in one `data` column, as upstream
-- does (src/db/schema.rs:11): the JSON of the matching type, so a login is in
-- `data` for a type of 1, a card for a type of 3, and so on. The eight type
-- fields the API returns are filled in from that one column.
CREATE TABLE IF NOT EXISTS ciphers (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT,
  organization_id TEXT,
  type INTEGER NOT NULL,
  name TEXT,
  notes TEXT,
  fields TEXT,
  -- The encrypted content of the item, as JSON, keyed by the type.
  data TEXT,
  -- The passwords the user has used for this item, as JSON.
  password_history TEXT,
  revision_date INTEGER,
  deleted_date INTEGER,
  creation_date INTEGER,
  reprompt INTEGER DEFAULT 0,
  key TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_ciphers_user_id ON ciphers(user_id);
CREATE INDEX IF NOT EXISTS idx_ciphers_organization_id ON ciphers(organization_id);
CREATE INDEX IF NOT EXISTS idx_ciphers_revision_date ON ciphers(revision_date);
CREATE INDEX IF NOT EXISTS idx_ciphers_deleted_date ON ciphers(deleted_date);

-- Folders table
CREATE TABLE IF NOT EXISTS folders (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_folders_user_id ON folders(user_id);

-- Organizations table
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT NOT NULL PRIMARY KEY,
  name TEXT NOT NULL,
  billing_email TEXT,
  business_name TEXT,
  identifier TEXT,
  enabled INTEGER DEFAULT 1,
  created_at INTEGER,
  updated_at INTEGER,
  use_groups INTEGER DEFAULT 0,
  use_directory INTEGER DEFAULT 0,
  use_events INTEGER DEFAULT 0,
  use_totp INTEGER DEFAULT 1,
  use_policies INTEGER DEFAULT 0,
  use_secrets_manager INTEGER DEFAULT 0,
  max_collections INTEGER,
  max_storage INTEGER,
  seats INTEGER,
  plan TEXT,
  key TEXT,
  private_key TEXT,
  -- The organization's RSA public key (upstream `organizations.public_key`).
  -- The clients wrap organization keys with it; `GET /api/organizations/:id/public-key`
  -- and the bulk member public-keys flow read it.
  public_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_organizations_identifier ON organizations(identifier);

-- Users-Organizations (membership) table
CREATE TABLE IF NOT EXISTS users_organizations (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  access_all INTEGER DEFAULT 0,
  access_secret_manager INTEGER DEFAULT 0,
  key TEXT,
  type INTEGER NOT NULL,
  status INTEGER NOT NULL,
  enabled INTEGER DEFAULT 1,
  confirmed INTEGER DEFAULT 1,
  created_at INTEGER,
  updated_at INTEGER,
  has_password INTEGER DEFAULT 1,
  -- The directory's id for the member (upstream's `users_organizations.external_id`),
  -- used by LDAP imports upstream and shown by the Admin Console.
  external_id TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_users_organizations_user_id ON users_organizations(user_id);
CREATE INDEX IF NOT EXISTS idx_users_organizations_org_id ON users_organizations(organization_id);

-- Collections table
CREATE TABLE IF NOT EXISTS collections (
  id TEXT NOT NULL PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT,
  external_id TEXT,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_collections_org_id ON collections(org_id);

-- Ciphers-Collections junction table
CREATE TABLE IF NOT EXISTS ciphers_collections (
  cipher_id TEXT NOT NULL,
  collection_id TEXT NOT NULL,
  PRIMARY KEY (cipher_id, collection_id),
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id),
  FOREIGN KEY (collection_id) REFERENCES collections(id)
);

-- Folders-Ciphers junction table
CREATE TABLE IF NOT EXISTS folders_ciphers (
  folder_id TEXT NOT NULL,
  cipher_id TEXT NOT NULL,
  PRIMARY KEY (folder_id, cipher_id),
  FOREIGN KEY (folder_id) REFERENCES folders(id),
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id)
);

-- Collections-Groups junction table
CREATE TABLE IF NOT EXISTS collections_groups (
  collection_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  read_only INTEGER DEFAULT 0,
  hide_passwords INTEGER DEFAULT 0,
  manage INTEGER DEFAULT 0,
  PRIMARY KEY (collection_id, group_id),
  FOREIGN KEY (collection_id) REFERENCES collections(id),
  FOREIGN KEY (group_id) REFERENCES groups(id)
);

-- Users-Collections table (a user's access to a collection)
--
-- How a member may use one collection: whether they can only read it, whether
-- the passwords are hidden from them, and whether they may manage it.
CREATE TABLE IF NOT EXISTS users_collections (
  user_id TEXT NOT NULL,
  collection_id TEXT NOT NULL,
  read_only INTEGER DEFAULT 0,
  hide_passwords INTEGER DEFAULT 0,
  manage INTEGER DEFAULT 0,
  PRIMARY KEY (user_id, collection_id),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (collection_id) REFERENCES collections(id)
);

CREATE INDEX IF NOT EXISTS idx_uc_user_id ON users_collections(user_id);
CREATE INDEX IF NOT EXISTS idx_uc_collection_id ON users_collections(collection_id);

-- Groups table
CREATE TABLE IF NOT EXISTS groups (
  id TEXT NOT NULL PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT,
  access_all INTEGER DEFAULT 0,
  external_id TEXT,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_groups_org_id ON groups(org_id);

-- Groups-Users junction table
CREATE TABLE IF NOT EXISTS groups_users (
  group_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  PRIMARY KEY (group_id, user_id),
  FOREIGN KEY (group_id) REFERENCES groups(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Two-Factor Authentication table
CREATE TABLE IF NOT EXISTS twofactor (
  uuid TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT,
  type INTEGER NOT NULL,
  enabled INTEGER DEFAULT 1,
  data TEXT,
  -- TOTP replay protection. Upstream tracks the last time step whose code was
  -- accepted (src/db/models/two_factor.rs `pub last_used: i64`) so a code cannot
  -- be presented twice, even though the ±1 step window lets a code stay valid
  -- for up to 90 seconds. 0 means "no step has been consumed yet", which is
  -- what a freshly created twofactor row starts at upstream.
  last_used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_twofactor_user_id ON twofactor(user_id);

-- Two-Factor Incomplete (suspicious login detection)
CREATE TABLE IF NOT EXISTS twofactor_incomplete (
  uuid TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  device_identifier TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  created_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Two-Factor Duo Context
CREATE TABLE IF NOT EXISTS twofactor_duo_ctx (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  context TEXT NOT NULL,
  created_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Events table
CREATE TABLE IF NOT EXISTS event (
  uuid TEXT NOT NULL PRIMARY KEY,
  message TEXT,
  user_id TEXT,
  organization_id TEXT,
  cipher_id TEXT,
  collection_id TEXT,
  policy_id TEXT,
  group_id TEXT,
  emergency_access_id TEXT,
  device_id TEXT,
  atype INTEGER NOT NULL,
  item_type INTEGER,
  multiply INTEGER DEFAULT 1,
  date INTEGER NOT NULL,
  ip_address TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_event_user_id ON event(user_id);
CREATE INDEX IF NOT EXISTS idx_event_organization_id ON event(organization_id);
CREATE INDEX IF NOT EXISTS idx_event_date ON event(date);

-- Sends table
CREATE TABLE IF NOT EXISTS sends (
  uuid TEXT NOT NULL PRIMARY KEY,
  user_id TEXT NOT NULL,
  organization_id TEXT,
  type INTEGER NOT NULL,
  name TEXT,
  notes TEXT,
  data TEXT,
  key TEXT,
  text TEXT,
  file TEXT,
  deleter_id TEXT,
  deletion_date INTEGER,
  expiration_date INTEGER,
  expired INTEGER DEFAULT 0,
  hide_email INTEGER DEFAULT 0,
  access_count INTEGER DEFAULT 0,
  max_access_count INTEGER,
  creation_date INTEGER,
  revision_date INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_sends_user_id ON sends(user_id);
CREATE INDEX IF NOT EXISTS idx_sends_expiration_date ON sends(expiration_date);
CREATE INDEX IF NOT EXISTS idx_sends_deletion_date ON sends(deletion_date);

-- Attachments table
--
-- One row per file attached to an item. Upstream stores only the id, the
-- item, the encrypted name, the size and the attachment's own encryption key
-- (`Attachment`, src/db/models/attachment.rs:38); the clients decrypt the file
-- with `key`, so it has to travel with the row.
--
-- user_id and organization_id are the owner of the item, whichever it has:
-- a personal item's attachment gets the user, an organization's item gets the
-- organization and no user. Upstream has no uploader column, and because the
-- row points at an item rather than at whoever uploaded the file, a member
-- leaving the organization never blocks a deletion. The columns are nullable
-- for the same reason.
CREATE TABLE IF NOT EXISTS attachments (
  id TEXT NOT NULL PRIMARY KEY,
  cipher_id TEXT NOT NULL,
  user_id TEXT,
  organization_id TEXT,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  key TEXT,
  type TEXT,
  created_at INTEGER,
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (organization_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_attachments_cipher_id ON attachments(cipher_id);
CREATE INDEX IF NOT EXISTS idx_attachments_user_id ON attachments(user_id);

-- Invitations table
CREATE TABLE IF NOT EXISTS invitations (
  email TEXT NOT NULL PRIMARY KEY,
  organization_id TEXT NOT NULL,
  inviter_id TEXT NOT NULL,
  confirmed INTEGER DEFAULT 1,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (organization_id) REFERENCES organizations(id),
  FOREIGN KEY (inviter_id) REFERENCES users(id)
);

-- Emergency Access table
CREATE TABLE IF NOT EXISTS emergency_access (
  id TEXT NOT NULL PRIMARY KEY,
  grantor_id TEXT NOT NULL,
  grantee_id TEXT,
  email TEXT,
  key_encrypted TEXT,
  status INTEGER NOT NULL,
  type INTEGER NOT NULL,
  wait_time_days INTEGER DEFAULT 0,
  creation_date INTEGER,
  updated_at INTEGER,
  last_notification_date INTEGER,
  request_date INTEGER,
  response_date INTEGER,
  view_count INTEGER DEFAULT 0,
  FOREIGN KEY (grantor_id) REFERENCES users(id),
  FOREIGN KEY (grantee_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_emergency_access_grantor_id ON emergency_access(grantor_id);
CREATE INDEX IF NOT EXISTS idx_emergency_access_grantee_id ON emergency_access(grantee_id);

-- Organization Policies table
CREATE TABLE IF NOT EXISTS org_policies (
  uuid TEXT NOT NULL PRIMARY KEY,
  org_id TEXT NOT NULL,
  atype INTEGER NOT NULL,
  data TEXT,
  enabled INTEGER DEFAULT 1,
  created_at INTEGER,
  updated_at INTEGER,
  FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_org_policies_org_id ON org_policies(org_id);

-- Organization API Keys table
CREATE TABLE IF NOT EXISTS organization_api_key (
  id TEXT NOT NULL PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  key TEXT NOT NULL,
  access_service INTEGER NOT NULL,
  enabled INTEGER DEFAULT 1,
  created_at INTEGER,
  refreshed_at INTEGER,
  FOREIGN KEY (org_id) REFERENCES organizations(id)
);

CREATE INDEX IF NOT EXISTS idx_organization_api_key_org_id ON organization_api_key(org_id);

-- Favorites table
CREATE TABLE IF NOT EXISTS favorites (
  user_id TEXT NOT NULL,
  cipher_id TEXT NOT NULL,
  PRIMARY KEY (user_id, cipher_id),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id)
);

-- Archives table
-- Archives table (items a user has put away)
--
-- Archiving is per user, so the same item can be archived by one member of an
-- organization and not by another.
CREATE TABLE IF NOT EXISTS archives (
  user_id TEXT NOT NULL,
  cipher_id TEXT NOT NULL,
  archived_at INTEGER,
  PRIMARY KEY (user_id, cipher_id),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (cipher_id) REFERENCES ciphers(id)
);

-- Auth Requests table
CREATE TABLE IF NOT EXISTS auth_requests (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT,
  email TEXT,
  request_email TEXT,
  public_key TEXT,
  access_code TEXT,
  request_ip TEXT,
  created_at INTEGER,
  request_device_identifier TEXT,
  type INTEGER,
  approved INTEGER,
  approval_date INTEGER,
  response TEXT,
  response_device_id TEXT,
  key TEXT,
  master_password_hash TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_auth_requests_user_id ON auth_requests(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_requests_email ON auth_requests(email);

-- SSO Auth table
CREATE TABLE IF NOT EXISTS sso_auth (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT,
  email TEXT NOT NULL,
  sso_organization_id TEXT,
  sso_config_id TEXT,
  provider_subject TEXT NOT NULL,
  access_code TEXT NOT NULL,
  request_ip TEXT,
  created_at INTEGER,
  deleted_at INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_sso_auth_user_id ON sso_auth(user_id);
CREATE INDEX IF NOT EXISTS idx_sso_auth_email ON sso_auth(email);

-- SSO Users table
CREATE TABLE IF NOT EXISTS sso_users (
  id TEXT NOT NULL PRIMARY KEY,
  user_id TEXT,
  sso_config_id TEXT,
  external_id TEXT,
  creation_date INTEGER,
  revision_date INTEGER,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_sso_users_user_id ON sso_users(user_id);
