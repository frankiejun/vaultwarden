/**
 * The membership states of an organization member.
 *
 * Upstream's `MembershipStatus` (src/db/models/organization.rs:103):
 *
 *   Revoked = -1, Invited = 0, Accepted = 1, Confirmed = 2
 *
 * A member is only a full member once the invitation has been confirmed.
 */
export const MEMBERSHIP_STATUS_REVOKED = -1;
export const MEMBERSHIP_STATUS_INVITED = 0;
export const MEMBERSHIP_STATUS_ACCEPTED = 1;
export const MEMBERSHIP_STATUS_CONFIRMED = 2;

/** The roles a member can have. */
export const MEMBERSHIP_TYPE_OWNER = 0;
export const MEMBERSHIP_TYPE_ADMIN = 1;
export const MEMBERSHIP_TYPE_USER = 2;
export const MEMBERSHIP_TYPE_MANAGER = 3;
export const MEMBERSHIP_TYPE_CUSTOM = 4;
