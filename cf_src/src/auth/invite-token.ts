/**
 * The signed invitation token an organization invite carries.
 *
 * Upstream mints it in `generate_invite_claims` (src/auth.rs:437) with the
 * `${domain_origin}|invite` issuer and the invited user's id, address, the
 * organization and the membership. The mail embeds it in the
 * `#/accept-organization/` link, and `POST /api/organizations/:id/users/:id/accept`
 * decodes it to prove the caller is the invited account.
 */
import { Env } from '../env';
import { loadOrCreateRSAKeys, signJWT, verifyJWT, inviteIssuer } from './jwt';

/** How long an invitation stays valid (upstream's INVITATION_EXPIRATION_HOURS, 120). */
export const INVITE_EXPIRY_SECONDS = 120 * 60 * 60;

/** What an invitation token carries (upstream's `InviteJwtClaims`). */
export interface InviteClaims {
  sub: string;
  email: string;
  org_id: string;
  member_id: string;
  invited_by_email?: string | null;
}

/** Mint an invitation token for a membership. */
export async function signInviteToken(env: Env, claims: InviteClaims): Promise<string> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return signJWT(
    {
      sub: claims.sub,
      email: claims.email,
      org_id: claims.org_id,
      member_id: claims.member_id,
      invited_by_email: claims.invited_by_email ?? null,
    },
    keyPair.privateKey,
    INVITE_EXPIRY_SECONDS,
    inviteIssuer(env.DOMAIN),
  );
}

/**
 * Verify an invitation token and return what it says, or null when it is
 * invalid, expired, or was minted by another deployment.
 */
export async function verifyInviteToken(env: Env, token: string): Promise<InviteClaims | null> {
  try {
    const keyPair = await loadOrCreateRSAKeys(env.KV);
    const payload = await verifyJWT(token, keyPair.publicKey, inviteIssuer(env.DOMAIN));
    if (
      typeof payload.sub !== 'string'
      || typeof payload.email !== 'string'
      || typeof payload.org_id !== 'string'
      || typeof payload.member_id !== 'string'
    ) {
      return null;
    }
    return {
      sub: payload.sub,
      email: payload.email,
      org_id: payload.org_id,
      member_id: payload.member_id,
      invited_by_email: typeof payload.invited_by_email === 'string' ? payload.invited_by_email : null,
    };
  } catch {
    return null;
  }
}
