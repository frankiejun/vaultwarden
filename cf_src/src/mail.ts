/**
 * Transactional mail, sent over the Resend HTTP API.
 *
 * Upstream sends through lettre/SMTP with Handlebars templates
 * (src/mail.rs + src/static/templates/email). Workers have no SMTP transport, so
 * this calls Resend's REST endpoint with fetch and renders plain HTML/text
 * inline. Only the six mail types the migration currently needs live here; the
 * rest are still upstream-only.
 *
 * Failures are surfaced as an Error so callers can decide. Upstream's own
 * callers differ: an invite or a registration verification email fails the
 * request with `?`, while a "new device logged in" notification is logged and
 * ignored. That choice stays with the caller rather than being buried here.
 */
import { Env } from './env';
import { signJWT, loadOrCreateRSAKeys } from './auth/jwt';

const RESEND_ENDPOINT = 'https://api.resend.com/emails';
/**
 * Set in the test harness to divert delivery: the message is recorded instead of
 * being sent, and the status code it records is what the caller sees. Absent in
 * production, so the real request path is unchanged.
 */
const CAPTURE_HOOK = '__VAULTWARDEN_MAIL_CAPTURE__';
const DEFAULT_FROM = 'Vaultwarden <noreply@example.com>';

/** A mail ready to hand to `sendMail`. */
export interface MailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
}

export class MailError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MailError';
  }
}

/** Whether mail can be sent at all: both a key and a sender must be configured. */
export function isMailEnabled(env: Env): boolean {
  return Boolean(env.RESEND_API_KEY) && Boolean(mailFrom(env));
}

/** The envelope sender, falling back to a placeholder when unset. */
export function mailFrom(env: Env): string {
  return env.MAIL_FROM || DEFAULT_FROM;
}

/**
 * Send one message through Resend.
 *
 * A non-2xx response, or a missing key, throws a MailError carrying the status
 * and body so callers can log why delivery failed without the request itself
 * turning into an unhandled 500.
 */
export async function sendMail(env: Env, message: MailMessage): Promise<void> {
  if (!env.RESEND_API_KEY) {
    throw new MailError('RESEND_API_KEY is not configured');
  }

  // Record and short-circuit when a harness installed the capture hook, so no
  // test ever performs a real network request.
  const capture = (globalThis as Record<string, unknown>)[CAPTURE_HOOK] as
    | ((entry: Record<string, unknown>) => number)
    | undefined;
  if (capture) {
    const status = capture({
      from: mailFrom(env),
      to: [message.to],
      subject: message.subject,
      html: message.html,
      text: message.text,
    });
    if (status < 200 || status >= 300) {
      throw new MailError(`Resend rejected the message: ${status} (captured)`);
    }
    return;
  }

  const response = await fetch(RESEND_ENDPOINT, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${env.RESEND_API_KEY}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      from: mailFrom(env),
      to: [message.to],
      subject: message.subject,
      html: message.html,
      text: message.text,
    }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new MailError(`Resend rejected the message: ${response.status} ${detail}`.trim());
  }
}

/**
 * Build the escape-hatched anchor tag both text and HTML bodies share. The URL
 * is already a fully-encoded query string, so it is placed as-is.
 */
function linkHtml(url: string): string {
  return `<a href="${escapeHtml(url)}">${escapeHtml(url)}</a>`;
}

/**
 * Render a mail whose whole point is a link, so the text part stays readable in
 * a terminal client and the HTML part renders a clickable anchor.
 */
function linkMessage(to: string, subject: string, intro: string, url: string): MailMessage {
  const text = `${intro}\n\n${url}\n`;
  const html = `<html><body><p>${escapeHtml(intro)}</p><p>${linkHtml(url)}</p></body></html>`;
  return { to, subject, html, text };
}

/** Render a mail that states a code or a fact, with no link. */
function plainMessage(to: string, subject: string, body: string): MailMessage {
  const text = `${body}\n`;
  const html = `<html><body><p>${escapeHtml(body).replace(/\n/g, '<br />')}</p></body></html>`;
  return { to, subject, html, text };
}

/**
 * Escape text for the HTML body. Entities are assembled from character codes
 * rather than written literally, so the surrounding escaping stays readable.
 */
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, `${String.fromCharCode(38)}amp${String.fromCharCode(59)}`)
    .replace(/</g, `${String.fromCharCode(38)}lt${String.fromCharCode(59)}`)
    .replace(/>/g, `${String.fromCharCode(38)}gt${String.fromCharCode(59)}`)
    .replace(/\u0022/g, `${String.fromCharCode(38)}quot${String.fromCharCode(59)}`);
}

/** A URL with query parameters appended, in the order given. */
function urlWithQuery(base: string, params: Array<[string, string]>): string {
  const query = params.map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`).join('&');
  return `${base}?${query}`;
}
/**
 * 1. Organization invitation.
 *
 * Carries a signed invite token in an accept-invitation link, bound to the
 * invited user, the organization and the membership being accepted. Upstream
 * also requires `initOrganization` and `orgUserHasExistingUser`, without which
 * the web vault rejects the invite client-side.
 */
export async function sendInvite(env: Env, params: {
  email: string;
  userId: string;
  orgId: string;
  memberId: string;
  orgName: string;
  invitedByEmail?: string;
  /**
   * Whether the invited address already has an account (upstream's
   * `orgUserHasExistingUser`). The Web Vault refuses the invitation client-side
   * when it is wrong, before any request reaches the server.
   */
  orgUserHasExistingUser?: boolean;
}): Promise<void> {
  const token = await signJWT(
    {
      sub: params.userId,
      email: params.email,
      org_id: params.orgId,
      member_id: params.memberId,
      invited_by_email: params.invitedByEmail ?? null,
    },
    await requirePrivateKey(env),
    INVITE_EXPIRY_SECONDS,
    inviteIssuer(env.DOMAIN),
  );

  const url = urlWithQuery(`${env.DOMAIN}/#/accept-organization/`, [
    ['email', params.email],
    ['organizationName', params.orgName],
    ['organizationId', params.orgId],
    ['organizationUserId', params.memberId],
    ['token', token],
    ['initOrganization', 'false'],
    ['orgUserHasExistingUser', String(params.orgUserHasExistingUser ?? true)],
  ]);

  await sendMail(env, linkMessage(
    params.email,
    `Join ${params.orgName} on Bitwarden`,
    `You have been invited to join ${params.orgName}. Use the link below to accept:`,
    url,
  ));
}

/**
 * 2. Email verification for an existing account.
 *
 * Sent when a login or an email change asks the user to confirm their address,
 * so it carries a verification token the confirm endpoint must accept.
 */
export async function sendVerifyEmail(env: Env, params: { email: string; userId: string }): Promise<void> {
  const token = await signJWT(
    { sub: params.userId },
    await requirePrivateKey(env),
    INVITE_EXPIRY_SECONDS,
    inviteIssuer(env.DOMAIN, 'verifyemail'),
  );

  const url = urlWithQuery(`${env.DOMAIN}/#/verify-email/`, [
    ['userId', params.userId],
    ['token', token],
  ]);

  await sendMail(env, linkMessage(
    params.email,
    'Verify your Bitwarden email address',
    'Confirm this address belongs to your Bitwarden account:',
    url,
  ));
}

/**
 * 3. Registration verification.
 *
 * Upstream calls this only when signups require a verified email. Unlike the
 * others, the token is minted by the registration flow itself — it also carries
 * the pending email and display name, so this function takes it as-is rather
 * than issuing its own.
 */
export async function sendRegisterVerifyEmail(env: Env, params: { email: string; token: string }): Promise<void> {
  const url = urlWithQuery(`${env.DOMAIN}/#/finish-signup/`, [
    ['email', params.email],
    ['token', params.token],
    ['fromEmail', 'true'],
  ]);

  await sendMail(env, linkMessage(
    params.email,
    'Verify your Bitwarden email address',
    'Finish setting up your Bitwarden account:',
    url,
  ));
}

/**
 * 4. Master password hint.
 *
 * Upstream sends a different mail depending on whether a hint was set, mostly so
 * the "no hint on file" case does not confirm the account exists. Here the reply
 * text differs but the status is identical either way.
 */
export async function sendPasswordHint(env: Env, params: { email: string; hint?: string | null }): Promise<void> {
  const body = params.hint
    ? `Your Bitwarden master password hint: ${params.hint}`
    : 'Your Bitwarden account has no master password hint set.';

  await sendMail(env, plainMessage(
    params.email,
    'Bitwarden master password hint',
    body,
  ));
}

/**
 * 5. Email-based 2FA verification code.
 *
 * The code is generated and persisted by the 2FA flow, which then hands it here;
 * this function only delivers it. Nothing is signed, since the code is the
 * secret the user types back.
 */
export async function sendTwoFactorToken(env: Env, params: { email: string; token: string }): Promise<void> {
  await sendMail(env, plainMessage(
    params.email,
    'Bitwarden verification code',
    `Your Bitwarden verification code is: ${params.token}`,
  ));
}

/**
 * 6. Notification that a device logged in from somewhere new.
 *
 * A security notice, not a challenge: it reports the address, device and time so
 * the account owner can spot an unfamiliar one. Load-bearing for a check but
 * never for an assertion.
 */
export async function sendNewDeviceLoggedIn(env: Env, params: {
  email: string;
  ip: string;
  deviceName: string;
  deviceType: string;
  /** UNIX seconds, so the mail is reproducible in tests. */
  at: number;
}): Promise<void> {
  await sendMail(env, plainMessage(
    params.email,
    'New device logged in to your Bitwarden account',
    [
      `A new device logged in to your Bitwarden account.`,
      `IP address: ${params.ip}`,
      `Device: ${params.deviceName} (${params.deviceType})`,
      `Time: ${formatIso(params.at)}`,
    ].join('\n'),
  ));
}

/**
 * 8. Notification that a recovery code was used.
 *
 * Upstream sends this after a two-step login was recovered, which strips every
 * 2FA method from the account. The mail is the owner's only early warning that
 * this happened, so it names the IP and time.
 */
export async function sendRecoverTwoFactor(env: Env, params: { email: string; ip: string; at: number }): Promise<void> {
  await sendMail(env, plainMessage(
    params.email,
    'Your Bitwarden two-step login was recovered',
    [
      'Your Bitwarden account was recovered using a recovery code, which removed',
      'all of its two-step login methods.',
      `IP address: ${params.ip}`,
      `Time: ${formatIso(params.at)}`,
    ].join('\n'),
  ));
}

/**
 * 9. Notification that an email address change was requested.
 *
 * The code is sent to the *new* address, so whoever controls that address has
 * to prove it before the change goes through. Upstream sends the same six
 * digit code from its `change_email` template.
 */
export async function sendChangeEmail(env: Env, params: { email: string; token: string }): Promise<void> {
  await sendMail(env, plainMessage(
    params.email,
    'Your Email Change',
    [
      'To finalize changing your email address enter the following code in web vault:',
      params.token,
      '',
      'If you did not try to change your email address, contact your administrator.',
    ].join('\n'),
  ));
}

/**
 * Upstream defaults INVITATION_EXPIRATION_HOURS to 120, and the verify-email
 * token shares that lifetime.
 */
const INVITE_EXPIRY_SECONDS = 120 * 60 * 60;

/** The signing key mail tokens use, lazily read from KV. */
async function requirePrivateKey(env: Env): Promise<CryptoKey> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return keyPair.privateKey;
}

/**
 * Issuer for the email-verification token, derived from DOMAIN as upstream does
 * (`format!("{}|verifyemail", domain_origin)`), so a token from one deployment
 * is not accepted by another.
 */
export function verifyEmailIssuer(domain: string): string {
  return `${domainOrigin(domain)}|verifyemail`;
}

/**
 * Invitation-family issuers, all derived from DOMAIN as upstream does, so a
 * token from one deployment is not accepted by another.
 */
function inviteIssuer(domain: string, kind = 'invite'): string {
  return `${domainOrigin(domain)}|${kind}`;
}

function domainOrigin(domain: string): string {
  try {
    return new URL(domain).origin;
  } catch {
    return domain;
  }
}

/** A UNIX timestamp as an ISO instant, stable across timezones. */
function formatIso(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}
