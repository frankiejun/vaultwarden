import { loadOrCreateRSAKeys, signJWT, verifyJWT } from './jwt';

/**
 * Short-lived download tokens for attachments and Send files.
 *
 * Upstream signs them so a URL handed to a browser can be used without the
 * access token, and so the URL stops working on its own:
 *
 * - an attachment download: issuer `<origin>|file_download`, 1 minute, claims
 *   `sub` = cipher id and `fileId` = attachment id (src/auth.rs:452)
 * - a Send file download: issuer `<origin>|send`, 2 minutes, claim `sub` =
 *   `{send_id}/{file_id}` (src/auth.rs:580)
 *
 * The token is a bearer credential for exactly one file, so both functions
 * only check the signature, issuer and expiry; the route compares the claims
 * with the path it was called on.
 */

/** Upstream's JWT_FILE_DOWNLOAD_ISSUER (src/auth.rs:65). */
export function fileDownloadIssuer(domain: string): string {
  return `${domainOrigin(domain)}|file_download`;
}

/** Upstream's JWT_SEND_ISSUER (src/auth.rs:62). */
export function sendIssuer(domain: string): string {
  return `${domainOrigin(domain)}|send`;
}

/** Scheme + host + port of a URL, without any path or trailing slash. */
function domainOrigin(domain: string): string {
  try {
    return new URL(domain).origin;
  } catch {
    return domain;
  }
}

/** How long an attachment download URL stays valid (upstream: one minute). */
export const ATTACHMENT_DOWNLOAD_EXPIRY_SECONDS = 60;
/** How long a Send file download URL stays valid (upstream: two minutes). */
export const SEND_DOWNLOAD_EXPIRY_SECONDS = 120;

/** Sign a download URL for one attachment. */
export async function createAttachmentDownloadToken(
  env: { KV: KVNamespace; DOMAIN: string },
  cipherId: string,
  attachmentId: string,
): Promise<string> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return signJWT(
    { sub: cipherId, fileId: attachmentId },
    keyPair.privateKey,
    ATTACHMENT_DOWNLOAD_EXPIRY_SECONDS,
    fileDownloadIssuer(env.DOMAIN),
  );
}

/**
 * Verify an attachment download token and return the cipher and attachment it
 * names, or null. The caller must still compare them with the path.
 */
export async function verifyAttachmentDownloadToken(
  env: { KV: KVNamespace; DOMAIN: string },
  token: string,
): Promise<{ cipherId: string; attachmentId: string } | null> {
  try {
    const keyPair = await loadOrCreateRSAKeys(env.KV);
    const payload = await verifyJWT(token, keyPair.publicKey, fileDownloadIssuer(env.DOMAIN));
    if (typeof payload.sub !== 'string' || typeof payload.fileId !== 'string') return null;
    return { cipherId: payload.sub, attachmentId: payload.fileId };
  } catch {
    return null;
  }
}

/** Sign a download URL for one Send file. */
export async function createSendDownloadToken(
  env: { KV: KVNamespace; DOMAIN: string },
  sendId: string,
  fileId: string,
): Promise<string> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return signJWT(
    { sub: `${sendId}/${fileId}` },
    keyPair.privateKey,
    SEND_DOWNLOAD_EXPIRY_SECONDS,
    sendIssuer(env.DOMAIN),
  );
}

/**
 * Verify a Send file download token and return `{sendId, fileId}`, or null.
 */
export async function verifySendDownloadToken(
  env: { KV: KVNamespace; DOMAIN: string },
  token: string,
): Promise<{ sendId: string; fileId: string } | null> {
  try {
    const keyPair = await loadOrCreateRSAKeys(env.KV);
    const payload = await verifyJWT(token, keyPair.publicKey, sendIssuer(env.DOMAIN));
    if (typeof payload.sub !== 'string') return null;
    const parts = payload.sub.split('/');
    if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
    return { sendId: parts[0], fileId: parts[1] };
  } catch {
    return null;
  }
}

/**
 * A Send access token, the Bearer credential an anonymous visitor gets from
 * `POST /identity/connect/token` with `grant_type=send_access` and presents to
 * read the Send (upstream `SendTokens`, src/auth/send.rs:19).
 *
 * It is the same issuer and two-minute lifetime as the file download token,
 * but its subject is only the send id.
 */
export async function createSendAccessToken(env: { KV: KVNamespace; DOMAIN: string }, sendId: string): Promise<string> {
  const keyPair = await loadOrCreateRSAKeys(env.KV);
  return signJWT({ sub: sendId }, keyPair.privateKey, SEND_DOWNLOAD_EXPIRY_SECONDS, sendIssuer(env.DOMAIN));
}

/** Verify a Send access token and return the send id it names, or null. */
export async function verifySendAccessToken(env: { KV: KVNamespace; DOMAIN: string }, token: string): Promise<string | null> {
  try {
    const keyPair = await loadOrCreateRSAKeys(env.KV);
    const payload = await verifyJWT(token, keyPair.publicKey, sendIssuer(env.DOMAIN));
    // A send access token's subject is a bare send id, not the
    // `{send_id}/{file_id}` of a download token.
    if (typeof payload.sub !== 'string' || payload.sub.includes('/')) return null;
    return payload.sub;
  } catch {
    return null;
  }
}
