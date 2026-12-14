/**
 * The profile and organization objects the Bitwarden API returns.
 *
 * Upstream builds these in `User::to_json` (src/db/models/user.rs:404) and
 * `Membership::to_json` (src/db/models/organization.rs:782), shapes the
 * clients are written against. Both sync and GET /api/accounts/profile answer
 * with the profile, so the two cannot drift apart.
 */
import { and, eq, inArray } from 'drizzle-orm';
import type { Database } from '../db';
import { organizations, users, usersOrganizations } from '../db/schema';
import {
  MEMBERSHIP_STATUS_ACCEPTED,
  MEMBERSHIP_STATUS_CONFIRMED,
  MEMBERSHIP_TYPE_CUSTOM,
  MEMBERSHIP_TYPE_MANAGER,
} from '../db/membership';
import { formatDate } from './cipher-serialize';
import { MembershipAccess, UserAccess, loadUserAccess } from './cipher-access';
import { findTwoFactorMethods } from '../db/two-factor';

/** The parts of the user row the profile is made of. */
export type ProfileUser = typeof users.$inferSelect;

/** The parts of the organization row a membership is made of. */
type OrgRow = Pick<typeof organizations.$inferSelect, 'id' | 'name' | 'privateKey'>;

/**
 * The permissions object of a profile organization.
 *
 * cf_src stores no Custom role permissions, so the only ones ever granted are
 * the three a legacy Manager with access to everything is shown with
 * (upstream's `legacy_manager_permissions`, organization.rs:589).
 */
function membershipPermissions(membership: MembershipAccess): Record<string, boolean> {
  const managerGrants = membership.type === MEMBERSHIP_TYPE_MANAGER && membership.accessAll;
  return {
    manageSso: false,
    manageScim: false,
    manageUsers: false,
    manageGroups: false,
    managePolicies: false,
    createNewCollections: managerGrants,
    editAnyCollection: managerGrants,
    deleteAnyCollection: managerGrants,
    accessEventLogs: false,
    accessImportExport: false,
    accessReports: false,
    manageResetPassword: false,
  };
}

/**
 * One membership of the user, as a `profileOrganization`
 * (src/db/models/organization.rs:782).
 *
 * `resetPasswordEnrolled` is always false and `hasPublicAndPrivateKeys` only
 * looks at the private key: cf_src's organization table keeps no public key
 * and no reset-password enrollment, both of which upstream would report here.
 * `useEvents` and `useGroups` are upstream's defaults, since cf_src has no
 * configuration for either.
 */
export function serializeProfileOrganization(
  org: OrgRow,
  membership: MembershipAccess,
  userId: string,
  mailEnabled: boolean,
): Record<string, unknown> {
  return {
    id: org.id,
    identifier: null,
    name: org.name,
    seats: 20,
    maxCollections: null,
    usersGetPremium: true,
    use2fa: true,
    useDirectory: false,
    useEvents: false,
    useGroups: false,
    useTotp: true,
    useScim: false,
    usePolicies: true,
    useApi: true,
    selfHost: true,
    hasPublicAndPrivateKeys: org.privateKey !== null,
    resetPasswordEnrolled: false,
    useResetPassword: mailEnabled,
    ssoBound: false,
    useSso: false,
    ssoEnabled: false,
    useKeyConnector: false,
    useSecretsManager: false,
    usePasswordManager: true,
    useCustomPermissions: true,
    useActivateAutofillPolicy: false,
    useAdminSponsoredFamilies: false,
    useRiskInsights: false,
    useDisableSMAdsForUsers: true,
    useInviteLinks: false,
    useMyItems: true,
    useOrganizationDomains: false,
    usePam: false,
    usePhishingBlocker: false,
    useAutomaticUserConfirmation: false,

    organizationUserId: membership.id,
    providerId: null,
    providerName: null,
    providerType: null,
    familySponsorshipFriendlyName: null,
    familySponsorshipAvailable: false,
    isAdminInitiated: false,
    productTierType: 3,
    keyConnectorEnabled: false,
    keyConnectorUrl: null,
    familySponsorshipLastSyncDate: null,
    familySponsorshipValidUntil: null,
    familySponsorshipToDelete: null,
    accessSecretsManager: false,
    accessPam: false,
    // A Manager and above with access to everything may create collections;
    // everyone else may create only the ones they manage (upstream compares
    // the stored role number, where Manager is 3).
    limitCollectionCreation: membership.type < MEMBERSHIP_TYPE_MANAGER || !membership.accessAll,
    limitCollectionDeletion: true,
    limitItemDeletion: false,
    allowAdminAccessToAllCollectionItems: true,
    userIsClaimedByOrganization: false,

    permissions: membershipPermissions(membership),

    maxStorageGb: 32767,

    userId,
    // An accepted (not yet confirmed) member has no key yet; send null like
    // upstream, not "".
    key: membership.key ? membership.key : null,
    status: membership.status,
    // The clients no longer know the legacy Manager role; it is shown as a
    // Custom role (upstream's `type_manager_as_custom`).
    type: membership.type === MEMBERSHIP_TYPE_MANAGER ? MEMBERSHIP_TYPE_CUSTOM : membership.type,
    enabled: true,

    object: 'profileOrganization',
  };
}

/** A membership row together with the organization it points at. */
interface JoinedMembership {
  membership: MembershipAccess;
  org: OrgRow;
}

/**
 * The user's memberships in the given statuses, for organizations that are
 * still enabled, with each organization attached.
 *
 * `access` supplies the membership rows, which sync has already loaded for its
 * other queries; the organizations they point at are looked up in one query.
 */
export async function loadProfileOrganizations(
  db: Database,
  access: UserAccess,
  statuses: number[],
): Promise<JoinedMembership[]> {
  const wanted = new Set(statuses);
  const memberships = [...access.memberships.values()].filter((membership) =>
    wanted.has(membership.status) && membership.enabled && membership.organizationEnabled
  );
  if (memberships.length === 0) return [];

  const orgRows = await db.select({
    id: organizations.id,
    name: organizations.name,
    privateKey: organizations.privateKey,
  })
    .from(organizations)
    .where(inArray(organizations.id, memberships.map((membership) => membership.organizationId)))
    .all();
  const orgs = new Map(orgRows.map((org) => [org.id, org]));

  const result: JoinedMembership[] = [];
  for (const membership of memberships) {
    const org = orgs.get(membership.organizationId);
    if (org) result.push({ membership, org });
  }
  return result;
}

/**
 * The `accountKeys` object of the profile, null without a key pair.
 *
 * cf_src has no v2 signing keys (upstream's `User::is_v2`), so the signed
 * public key, the signature key pair and the security state are all null on
 * the accounts that have a private key.
 */
function accountKeys(user: ProfileUser): Record<string, unknown> | null {
  if (user.privateKey === null) return null;
  return {
    publicKeyEncryptionKeyPair: {
      wrappedPrivateKey: user.privateKey,
      publicKey: user.publicKey,
      signedPublicKey: null,
      object: 'publicKeyEncryptionKeyPair',
    },
    securityState: null,
    signatureKeyPair: null,
    object: 'privateKeys',
  };
}

/**
 * The user's profile, as both sync and GET /api/accounts/profile return it
 * (upstream's `User::to_json`, src/db/models/user.rs:404).
 *
 * `emailVerified` follows upstream's `verified()`: without mail configured,
 * every address counts as verified, because nothing would ever send a
 * verification message. `twoFactorEnabled` is computed from the twofactor
 * rows (only the login methods, not the internal records) instead of being
 * stored.
 *
 * `access` is the user's memberships and grants, already loaded; sync has it
 * for its item queries anyway, and loading it once is what keeps the profile
 * from costing a query per organization.
 */
export async function serializeProfile(
  db: Database,
  user: ProfileUser,
  access: UserAccess,
  mailEnabled: boolean,
): Promise<Record<string, unknown>> {
  const confirmed = await loadProfileOrganizations(db, access, [MEMBERSHIP_STATUS_CONFIRMED]);
  const accepted = await loadProfileOrganizations(db, access, [
    MEMBERSHIP_STATUS_ACCEPTED,
    MEMBERSHIP_STATUS_CONFIRMED,
  ]);

  const twoFactorMethods = await findTwoFactorMethods(db, user.id);

  // Upstream's UserStatus: Enabled = 0, Invited = 1. An account without a
  // password hash is an invitation that has not been accepted yet.
  const status = user.passwordHash ? 0 : 1;

  return {
    _status: status,
    accountKeys: accountKeys(user),
    id: user.id,
    name: user.name,
    email: user.email,
    // Upstream's verified(): without mail configured, every address counts as
    // verified, because nothing would ever send a verification message.
    emailVerified: !mailEnabled || user.emailVerifiedAt !== null,
    premium: true,
    premiumFromOrganization: false,
    culture: 'en-US',
    twoFactorEnabled: twoFactorMethods.length > 0,
    key: user.akey,
    privateKey: user.privateKey,
    securityStamp: user.securityStamp,
    organizations: confirmed.map((entry) => serializeProfileOrganization(entry.org, entry.membership, user.id, mailEnabled)),
    organizationsNew: accepted.map((entry) => serializeProfileOrganization(entry.org, entry.membership, user.id, mailEnabled)),
    providers: [],
    providerOrganizations: [],
    forcePasswordReset: false,
    avatarColor: user.avatarColor,
    usesKeyConnector: false,
    creationDate: formatDate(user.createdAt),
    object: 'profile',
  };
}
