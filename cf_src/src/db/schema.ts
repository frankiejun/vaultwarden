import { sqliteTable, text, integer, real, blob, primaryKey, index } from "drizzle-orm/sqlite-core";

// ---------------------------------------------------------------------------
// 1. users
// ---------------------------------------------------------------------------
export const users = sqliteTable(
  "users",
  {
    id: text("id").primaryKey(),
    email: text("email"),
    name: text("name"),
    passwordHash: text("password_hash"),
    passwordIterations: integer("password_iterations").default(100000),
    clientKdfType: integer("client_kdf_type").default(0),
    clientKdfIter: integer("client_kdf_iter").default(600000),
    clientKdfMemory: integer("client_kdf_memory"),
    clientKdfParallelism: integer("client_kdf_parallelism"),
    akey: text("akey"),
    privateKey: text("private_key"),
    publicKey: text("public_key"),
    securityStamp: text("security_stamp"),
    masterPasswordHint: text("master_password_hint"),
    emailVerified: integer("email_verified").default(0),
    emailVerifiedAt: integer("email_verified_at"),
    failedLoginAttempts: integer("failed_login_attempts").default(0),
    lastFailedLogin: integer("last_failed_login"),
    requiresPasswordChange: integer("requires_password_change").default(0),
    forcePasswordChange: integer("force_password_change").default(0),
    lastPasswordChange: integer("last_password_change"),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
    avatar: text("avatar"),
    apiKey: text("api_key"),
    apiKeyTimestamp: integer("api_key_timestamp"),
    premium: integer("premium").default(0),
    premiumExpiration: integer("premium_expiration"),
    maxPremiumStorage: real("max_premium_storage"),
    maxStorageGb: integer("max_storage_gb").default(0),
    // The default is the SQL literal `'[]'`, quoted to match what PRAGMA
    // reports, so the two schema definitions can be compared one to one. Every
    // insert sets the column to the JSON text `[]` explicitly; see
    // `registerUser`.
    equivalentDomains: text("equivalent_domains").notNull().default("'[]'"),
    excludedGlobals: text("excluded_globals").notNull().default("'[]'"),
    avatarColor: text("avatar_color"),
    totpRecover: text("totp_recover"),
    enabled: integer("enabled").notNull().default(1),
    verificationAt: integer("verification_at"),
    rotatedAt: integer("rotated_at"),
  },
  (t) => [
    index("idx_users_email").on(t.email),
    index("idx_users_api_key").on(t.apiKey),
    index("idx_users_premium").on(t.premium),
  ],
);

// ---------------------------------------------------------------------------
// 2. devices
// ---------------------------------------------------------------------------
export const devices = sqliteTable(
  "devices",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    name: text("name"),
    type: integer("type"),
    identifier: text("identifier"),
    refreshToken: text("refresh_token"),
    token: text("token"),
    pushToken: text("push_token"),
    twofactorRemember: text("twofactor_remember"),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_devices_user_id").on(t.userId),
    index("idx_devices_identifier").on(t.identifier),
    index("idx_devices_refresh_token").on(t.refreshToken),
  ],
);

// ---------------------------------------------------------------------------
// 3. ciphers
// ---------------------------------------------------------------------------
export const ciphers = sqliteTable(
  "ciphers",
  {
    id: text("id").primaryKey(),
    userId: text("user_id"),
    organizationId: text("organization_id"),
    type: integer("type").notNull(),
    name: text("name"),
    notes: text("notes"),
    fields: text("fields"),
    /** The encrypted content of the item, as JSON, keyed by the type. */
    data: text("data"),
    /** The passwords the user has used for this item, as JSON. */
    passwordHistory: text("password_history"),
    revisionDate: integer("revision_date"),
    deletedDate: integer("deleted_date"),
    creationDate: integer("creation_date"),
    reprompt: integer("reprompt").default(0),
    key: text("key"),
  },
  (t) => [
    index("idx_ciphers_user_id").on(t.userId),
    index("idx_ciphers_organization_id").on(t.organizationId),
    index("idx_ciphers_type").on(t.type),
    index("idx_ciphers_revision_date").on(t.revisionDate),
    index("idx_ciphers_deleted_date").on(t.deletedDate),
  ],
);

// ---------------------------------------------------------------------------
// 4. folders
// ---------------------------------------------------------------------------
export const folders = sqliteTable(
  "folders",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    name: text("name"),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [index("idx_folders_user_id").on(t.userId)],
);


// ---------------------------------------------------------------------------
// 5. organizations
// ---------------------------------------------------------------------------
export const organizations = sqliteTable(
  "organizations",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    billingEmail: text("billing_email"),
    businessName: text("business_name"),
    identifier: text("identifier"),
    enabled: integer("enabled").default(1),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
    useGroups: integer("use_groups").default(0),
    useDirectory: integer("use_directory").default(0),
    useEvents: integer("use_events").default(0),
    useTotp: integer("use_totp").default(1),
    usePolicies: integer("use_policies").default(0),
    useSecretsManager: integer("use_secrets_manager").default(0),
    maxCollections: integer("max_collections"),
    maxStorage: integer("max_storage"),
    seats: integer("seats"),
    plan: text("plan"),
    key: text("key"),
    privateKey: text("private_key"),
    /** The organization's RSA public key, upstream `organizations.public_key`. */
    publicKey: text("public_key"),
  },
  (t) => [
    index("idx_organizations_identifier").on(t.identifier),
    index("idx_organizations_billing_email").on(t.billingEmail),
  ],
);

// ---------------------------------------------------------------------------
// 6. users_organizations
// ---------------------------------------------------------------------------
export const usersOrganizations = sqliteTable(
  "users_organizations",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    organizationId: text("organization_id").notNull(),
    accessAll: integer("access_all").default(0),
    accessSecretManager: integer("access_secret_manager").default(0),
    key: text("key"),
    type: integer("type").notNull(),
    status: integer("status").notNull(),
    enabled: integer("enabled").default(1),
    confirmed: integer("confirmed").default(1),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
    hasPassword: integer("has_password").default(1),
    /** The directory's id for the member, upstream `users_organizations.external_id`. */
    externalId: text("external_id"),
  },
  (t) => [
    index("idx_users_orgs_user_id").on(t.userId),
    index("idx_users_orgs_org_id").on(t.organizationId),
    index("idx_users_orgs_status").on(t.status),
    index("idx_users_orgs_type").on(t.type),
  ],
);

// ---------------------------------------------------------------------------
// 7. collections
// ---------------------------------------------------------------------------
export const collections = sqliteTable(
  "collections",
  {
    id: text("id").primaryKey(),
    orgId: text("org_id").notNull(),
    name: text("name"),
    externalId: text("external_id"),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_collections_org_id").on(t.orgId),
    index("idx_collections_external_id").on(t.externalId),
  ],
);

// ---------------------------------------------------------------------------
// 7b. users_collections  (junction)
// ---------------------------------------------------------------------------
// A user's access to one collection: whether they may only read it, whether
// the passwords are hidden from them, and whether they may manage it.
export const usersCollections = sqliteTable(
  "users_collections",
  {
    userId: text("user_id").notNull(),
    collectionId: text("collection_id").notNull(),
    readOnly: integer("read_only").default(0),
    hidePasswords: integer("hide_passwords").default(0),
    manage: integer("manage").default(0),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.collectionId] }),
    index("idx_uc_user_id").on(t.userId),
    index("idx_uc_collection_id").on(t.collectionId),
  ],
);

// ---------------------------------------------------------------------------
// 8. ciphers_collections  (junction)
// ---------------------------------------------------------------------------
export const ciphersCollections = sqliteTable(
  "ciphers_collections",
  {
    cipherId: text("cipher_id").notNull(),
    collectionId: text("collection_id").notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.cipherId, t.collectionId] }),
    index("idx_cc_cipher_id").on(t.cipherId),
    index("idx_cc_collection_id").on(t.collectionId),
  ],
);

// ---------------------------------------------------------------------------
// 9. folders_ciphers  (junction)
// ---------------------------------------------------------------------------
export const foldersCiphers = sqliteTable(
  "folders_ciphers",
  {
    folderId: text("folder_id").notNull(),
    cipherId: text("cipher_id").notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.folderId, t.cipherId] }),
    index("idx_fc_folder_id").on(t.folderId),
    index("idx_fc_cipher_id").on(t.cipherId),
  ],
);

// ---------------------------------------------------------------------------
// 10. collections_groups  (junction)
// ---------------------------------------------------------------------------
export const collectionsGroups = sqliteTable(
  "collections_groups",
  {
    collectionId: text("collection_id").notNull(),
    groupId: text("group_id").notNull(),
    readOnly: integer("read_only").default(0),
    hidePasswords: integer("hide_passwords").default(0),
    manage: integer("manage").default(0),
  },
  (t) => [
    primaryKey({ columns: [t.collectionId, t.groupId] }),
    index("idx_cg_collection_id").on(t.collectionId),
    index("idx_cg_group_id").on(t.groupId),
  ],
);

// ---------------------------------------------------------------------------
// 11. groups
// ---------------------------------------------------------------------------
export const groups = sqliteTable(
  "groups",
  {
    id: text("id").primaryKey(),
    orgId: text("org_id").notNull(),
    name: text("name"),
    accessAll: integer("access_all").default(0),
    externalId: text("external_id"),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_groups_org_id").on(t.orgId),
    index("idx_groups_external_id").on(t.externalId),
  ],
);

// ---------------------------------------------------------------------------
// 12. groups_users  (junction)
// ---------------------------------------------------------------------------
export const groupsUsers = sqliteTable(
  "groups_users",
  {
    groupId: text("group_id").notNull(),
    userId: text("user_id").notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.groupId, t.userId] }),
    index("idx_gu_group_id").on(t.groupId),
    index("idx_gu_user_id").on(t.userId),
  ],
);

// ---------------------------------------------------------------------------
// 13. twofactor
// ---------------------------------------------------------------------------
export const twofactor = sqliteTable(
  "twofactor",
  {
    uuid: text("uuid").primaryKey(),
    userId: text("user_id").notNull(),
    name: text("name"),
    type: integer("type").notNull(),
    enabled: integer("enabled").default(1),
    data: text("data"),
    lastUsed: integer("last_used").notNull().default(0),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_twofactor_user_id").on(t.userId),
    index("idx_twofactor_type").on(t.type),
  ],
);

// ---------------------------------------------------------------------------
// 14. twofactor_incomplete
// ---------------------------------------------------------------------------
export const twofactorIncomplete = sqliteTable(
  "twofactor_incomplete",
  {
    uuid: text("uuid").primaryKey(),
    userId: text("user_id").notNull(),
    email: text("email").notNull(),
    deviceIdentifier: text("device_identifier").notNull(),
    ipAddress: text("ip_address").notNull(),
    createdAt: integer("created_at"),
  },
  (t) => [
    index("idx_tfi_user_id").on(t.userId),
    index("idx_tfi_email").on(t.email),
  ],
);

// ---------------------------------------------------------------------------
// 15. twofactor_duo_ctx
// ---------------------------------------------------------------------------
export const twofactorDuoCtx = sqliteTable(
  "twofactor_duo_ctx",
  {
    id: text("id").primaryKey(),
    userId: text("user_id").notNull(),
    context: text("context").notNull(),
    createdAt: integer("created_at"),
  },
  (t) => [
    index("idx_tfdc_user_id").on(t.userId),
  ],
);

// ---------------------------------------------------------------------------
// 16. event
// ---------------------------------------------------------------------------
export const event = sqliteTable(
  "event",
  {
    uuid: text("uuid").primaryKey(),
    message: text("message"),
    userId: text("user_id"),
    organizationId: text("organization_id"),
    cipherId: text("cipher_id"),
    collectionId: text("collection_id"),
    policyId: text("policy_id"),
    groupId: text("group_id"),
    emergencyAccessId: text("emergency_access_id"),
    deviceId: text("device_id"),
    atype: integer("atype").notNull(),
    itemType: integer("item_type"),
    multiply: integer("multiply").default(1),
    date: integer("date").notNull(),
    ipAddress: text("ip_address"),
  },
  (t) => [
    index("idx_event_user_id").on(t.userId),
    index("idx_event_organization_id").on(t.organizationId),
    index("idx_event_cipher_id").on(t.cipherId),
    index("idx_event_collection_id").on(t.collectionId),
    index("idx_event_policy_id").on(t.policyId),
    index("idx_event_group_id").on(t.groupId),
    index("idx_event_emergency_access_id").on(t.emergencyAccessId),
    index("idx_event_device_id").on(t.deviceId),
    index("idx_event_atype").on(t.atype),
    index("idx_event_date").on(t.date),
  ],
);

// ---------------------------------------------------------------------------
// 17. sends
// ---------------------------------------------------------------------------
export const sends = sqliteTable(
  "sends",
  {
    uuid: text("uuid").primaryKey(),
    userId: text("user_id").notNull(),
    organizationId: text("organization_id"),
    type: integer("type").notNull(),
    name: text("name"),
    notes: text("notes"),
    data: text("data"),
    key: text("key"),
    text: text("text"),
    file: text("file"),
    deleterId: text("deleter_id"),
    deletionDate: integer("deletion_date"),
    expirationDate: integer("expiration_date"),
    expired: integer("expired").default(0),
    hideEmail: integer("hide_email").default(0),
    accessCount: integer("access_count").default(0),
    maxAccessCount: integer("max_access_count"),
    creationDate: integer("creation_date"),
    revisionDate: integer("revision_date"),
  },
  (t) => [
    index("idx_sends_user_id").on(t.userId),
    index("idx_sends_organization_id").on(t.organizationId),
    index("idx_sends_type").on(t.type),
    index("idx_sends_expiration_date").on(t.expirationDate),
    index("idx_sends_creation_date").on(t.creationDate),
  ],
);

// ---------------------------------------------------------------------------
// 18. attachments
// ---------------------------------------------------------------------------
export const attachments = sqliteTable(
  "attachments",
  {
    id: text("id").primaryKey(),
    cipherId: text("cipher_id").notNull(),
    // The owner of the item: the user for a personal item, null for an
    // organization's (see migrations/0000_initial.sql).
    userId: text("user_id"),
    organizationId: text("organization_id"),
    name: text("name").notNull(),
    size: integer("size").notNull(),
    // The attachment's own encryption key, which the client needs to decrypt
    // the file.
    key: text("key"),
    type: text("type"),
    createdAt: integer("created_at"),
  },
  (t) => [
    index("idx_attachments_cipher_id").on(t.cipherId),
    index("idx_attachments_user_id").on(t.userId),
    index("idx_attachments_organization_id").on(t.organizationId),
  ],
);

// ---------------------------------------------------------------------------
// 19. invitations
// ---------------------------------------------------------------------------
export const invitations = sqliteTable(
  "invitations",
  {
    email: text("email").primaryKey(),
    organizationId: text("organization_id").notNull(),
    inviterId: text("inviter_id").notNull(),
    confirmed: integer("confirmed").default(1),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_invitations_org_id").on(t.organizationId),
    index("idx_invitations_inviter_id").on(t.inviterId),
  ],
);

// ---------------------------------------------------------------------------
// 20. emergency_access
// ---------------------------------------------------------------------------
export const emergencyAccess = sqliteTable(
  "emergency_access",
  {
    id: text("id").primaryKey(),
    grantorId: text("grantor_id").notNull(),
    granteeId: text("grantee_id"),
    email: text("email"),
    keyEncrypted: text("key_encrypted"),
    status: integer("status").notNull(),
    type: integer("type").notNull(),
    waitTimeDays: integer("wait_time_days").default(0),
    creationDate: integer("creation_date"),
    updatedAt: integer("updated_at"),
    lastNotificationDate: integer("last_notification_date"),
    requestDate: integer("request_date"),
    responseDate: integer("response_date"),
    viewCount: integer("view_count").default(0),
  },
  (t) => [
    index("idx_ea_grantor_id").on(t.grantorId),
    index("idx_ea_grantee_id").on(t.granteeId),
    index("idx_ea_email").on(t.email),
    index("idx_ea_status").on(t.status),
  ],
);

// ---------------------------------------------------------------------------
// 21. org_policies
// ---------------------------------------------------------------------------
export const orgPolicies = sqliteTable(
  "org_policies",
  {
    uuid: text("uuid").primaryKey(),
    orgId: text("org_id").notNull(),
    atype: integer("atype").notNull(),
    data: text("data"),
    enabled: integer("enabled").default(1),
    createdAt: integer("created_at"),
    updatedAt: integer("updated_at"),
  },
  (t) => [
    index("idx_org_policies_org_id").on(t.orgId),
    index("idx_org_policies_atype").on(t.atype),
  ],
);

// ---------------------------------------------------------------------------
// 22. organization_api_key
// ---------------------------------------------------------------------------
export const organizationApiKey = sqliteTable(
  "organization_api_key",
  {
    id: text("id").primaryKey(),
    orgId: text("org_id").notNull(),
    name: text("name").notNull(),
    key: text("key").notNull(),
    accessService: integer("access_service").notNull(),
    enabled: integer("enabled").default(1),
    createdAt: integer("created_at"),
    refreshedAt: integer("refreshed_at"),
  },
  (t) => [
    index("idx_org_api_key_org_id").on(t.orgId),
    index("idx_org_api_key_key").on(t.key),
  ],
);

// ---------------------------------------------------------------------------
// 23. favorites  (junction)
// ---------------------------------------------------------------------------
export const favorites = sqliteTable(
  "favorites",
  {
    userId: text("user_id").notNull(),
    cipherId: text("cipher_id").notNull(),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.cipherId] }),
    index("idx_favorites_user_id").on(t.userId),
    index("idx_favorites_cipher_id").on(t.cipherId),
  ],
);

// ---------------------------------------------------------------------------
// 24. archives
// ---------------------------------------------------------------------------
export const archives = sqliteTable(
  "archives",
  {
    userId: text("user_id").notNull(),
    cipherId: text("cipher_id").notNull(),
    archivedAt: integer("archived_at"),
  },
  (t) => [
    primaryKey({ columns: [t.userId, t.cipherId] }),
    index("idx_archives_user_id").on(t.userId),
  ],
);

// ---------------------------------------------------------------------------
// 25. auth_requests
// ---------------------------------------------------------------------------
export const authRequests = sqliteTable(
  "auth_requests",
  {
    id: text("id").primaryKey(),
    userId: text("user_id"),
    email: text("email"),
    requestEmail: text("request_email"),
    publicKey: text("public_key"),
    accessCode: text("access_code"),
    requestIp: text("request_ip"),
    createdAt: integer("created_at"),
    requestDeviceIdentifier: text("request_device_identifier"),
    /** Explicitly named so a column named `type` is never confused with Drizzle's internals. */
    authRequestType: integer("type"),
    approved: integer("approved"),
    approvalDate: integer("approval_date"),
    response: text("response"),
    responseDeviceId: text("response_device_id"),
    key: text("key"),
    masterPasswordHash: text("master_password_hash"),
  },
  (t) => [
    index("idx_auth_requests_user_id").on(t.userId),
    index("idx_auth_requests_email").on(t.email),
    index("idx_auth_requests_request_email").on(t.requestEmail),
  ],
);

// ---------------------------------------------------------------------------
// 26. sso_auth
// ---------------------------------------------------------------------------
export const ssoAuth = sqliteTable(
  "sso_auth",
  {
    id: text("id").primaryKey(),
    userId: text("user_id"),
    email: text("email").notNull(),
    ssoOrganizationId: text("sso_organization_id"),
    ssoConfigId: text("sso_config_id"),
    providerSubject: text("provider_subject").notNull(),
    accessCode: text("access_code").notNull(),
    requestIp: text("request_ip"),
    createdAt: integer("created_at"),
    deletedAt: integer("deleted_at"),
  },
  (t) => [
    index("idx_sso_auth_user_id").on(t.userId),
    index("idx_sso_auth_email").on(t.email),
    index("idx_sso_auth_sso_organization_id").on(t.ssoOrganizationId),
    index("idx_sso_auth_provider_subject").on(t.providerSubject),
  ],
);

// ---------------------------------------------------------------------------
// 27. sso_users
// ---------------------------------------------------------------------------
export const ssoUsers = sqliteTable(
  "sso_users",
  {
    id: text("id").primaryKey(),
    userId: text("user_id"),
    ssoConfigId: text("sso_config_id"),
    externalId: text("external_id"),
    creationDate: integer("creation_date"),
    revisionDate: integer("revision_date"),
  },
  (t) => [
    index("idx_sso_users_user_id").on(t.userId),
    index("idx_sso_users_sso_config_id").on(t.ssoConfigId),
    index("idx_sso_users_external_id").on(t.externalId),
  ],
);

// ---------------------------------------------------------------------------
// Combined schema export for drizzle() binding
// ---------------------------------------------------------------------------
export const schema = {
  users,
  devices,
  ciphers,
  folders,
  organizations,
  usersOrganizations,
  collections,
  usersCollections,
  ciphersCollections,
  foldersCiphers,
  collectionsGroups,
  groups,
  groupsUsers,
  twofactor,
  twofactorIncomplete,
  twofactorDuoCtx,
  event,
  sends,
  attachments,
  invitations,
  emergencyAccess,
  orgPolicies,
  organizationApiKey,
  favorites,
  archives,
  authRequests,
  ssoAuth,
  ssoUsers,
};

// Snake-case aliases for backward compatibility with API imports
export const users_organizations = usersOrganizations;
export const ciphers_collections = ciphersCollections;
export const folders_ciphers = foldersCiphers;
export const collections_groups = collectionsGroups;
export const groups_users = groupsUsers;
export const twofactor_incomplete = twofactorIncomplete;
export const twofactor_duo_ctx = twofactorDuoCtx;
export const org_policies = orgPolicies;
export const organization_api_key = organizationApiKey;
export const auth_requests = authRequests;
export const sso_auth = ssoAuth;
export const sso_users = ssoUsers;
