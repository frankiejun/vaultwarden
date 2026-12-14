/**
 * Login-with-device auth requests.
 *
 * A client that wants to sign in without typing the master password asks an
 * already-signed-in device to approve it. Upstream (src/api/core/accounts.rs:2483)
 * stores the request, pushes a notification to the approving device, and lets
 * the requesting device poll for the approval.
 *
 * The access code is never stored in the clear: it is kept as its SHA-256
 * digest and compared in constant time (upstream's `check_access_code`).
 */
import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware, rateLimitMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { authRequests, devices, users } from '../db/schema';
import { and, desc, eq, isNull } from 'drizzle-orm';
import { constantTimeStringEqual, formatDateMicros, getClientIp } from '../util';
import { deviceTypeName } from '../device-types';
import { notifyAnonymous, notifyUser } from './notifications';

const authRequestsRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

/** The SHA-256 digest of an access code, as upstream stores it. */
async function hashAccessCode(code: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(code));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** Compare a submitted access code with the stored digest in constant time. */
async function checkAccessCode(storedDigest: string | null, submitted: string): Promise<boolean> {
  return constantTimeStringEqual(await hashAccessCode(submitted), storedDigest ?? '');
}

/** The device type the client names in its header, or "Unknown Browser". */
function clientDeviceType(c: { req: { header: (name: string) => string | undefined } }): number {
  const value = parseInt(c.req.header('Device-Type') || '', 10);
  return Number.isInteger(value) ? value : 14;
}

/** A stored request, as the approving device sees it. */
function serializeAuthRequest(request: typeof authRequests.$inferSelect, env: Env): Record<string, unknown> {
  return {
    id: request.id,
    publicKey: request.publicKey,
    requestDeviceIdentifier: request.requestDeviceIdentifier,
    requestDeviceTypeValue: request.authRequestType,
    requestDeviceType: deviceTypeName(request.authRequestType ?? 14),
    requestIpAddress: request.requestIp,
    key: request.key,
    masterPasswordHash: request.masterPasswordHash,
    creationDate: formatDateMicros(request.createdAt),
    responseDate: formatDateMicros(request.approvalDate),
    requestApproved: request.approved === 1,
    origin: new URL(env.DOMAIN).origin,
    object: 'auth-request',
  };
}

/**
 * POST / - a new device asks to be approved
 *
 * The requesting device has no session yet, so this is only rate-limited.
 */
authRequestsRouter.post('/', rateLimitMiddleware('unauthenticated'), async (c) => {
  const body = await c.req.json<{
    accessCode?: string;
    deviceIdentifier?: string;
    email?: string;
    publicKey?: string;
  }>();

  const { accessCode, deviceIdentifier, email, publicKey } = body;
  if (!accessCode || !deviceIdentifier || !email || !publicKey) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Required fields are missing' }, 400);
  }

  const db = getDb(c.env);
  const user = await db.select({ id: users.id }).from(users)
    .where(eq(users.email, email.toLowerCase().trim())).get();
  if (!user) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'User not found' }, 400);
  }

  // The request names the device it was made from. That device has to belong
  // to the account and be the same type the client sends, as upstream checks
  // (accounts.rs:2505).
  const type = clientDeviceType(c);
  const device = await db.select().from(devices)
    .where(and(eq(devices.userId, user.id), eq(devices.identifier, deviceIdentifier)))
    .get();
  if (!device || device.type !== type) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Device verification failed' }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const id = crypto.randomUUID();
  await db.insert(authRequests).values({
    id,
    userId: user.id,
    email: user.id,
    publicKey,
    accessCode: await hashAccessCode(accessCode),
    requestIp: getClientIp(c),
    createdAt: now,
    requestDeviceIdentifier: deviceIdentifier,
    authRequestType: type,
    approved: null,
    approvalDate: null,
  }).run();

  // Tell the approving devices there is something to show.
  await notifyUser(c.env, user.id, {
    Type: 15, // AuthRequest
    Payload: { Id: id, UserId: user.id },
    ContextId: device.id,
  });

  const request = await db.select().from(authRequests).where(eq(authRequests.id, id)).get();
  return c.json(serializeAuthRequest(request!, c.env));
});

/**
 * GET /pending - the requests waiting for this user to approve
 *
 * Registered before `/:id`, or it would be taken as an id.
 */
authRequestsRouter.get('/pending', authMiddleware(), async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const rows = await db.select().from(authRequests)
    .where(and(eq(authRequests.userId, userId), isNull(authRequests.approved)))
    .orderBy(desc(authRequests.createdAt))
    .all();

  return c.json({
    data: rows.map((row) => serializeAuthRequest(row, c.env)),
    continuationToken: null,
    object: 'list',
  });
});

/**
 * GET /:id - one request, for the device that will approve it
 */
authRequestsRouter.get('/:id', authMiddleware(), async (c) => {
  const userId = c.get('userId');
  const requestId = c.req.param('id');
  const db = getDb(c.env);

  const request = await db.select().from(authRequests)
    .where(and(eq(authRequests.id, requestId), eq(authRequests.userId, userId)))
    .get();
  if (!request) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Record not found or user uuid does not match' }, 404);
  }

  return c.json(serializeAuthRequest(request, c.env));
});

/**
 * PUT /:id - approve or deny a request
 */
authRequestsRouter.put('/:id', authMiddleware(), async (c) => {
  const userId = c.get('userId');
  const requestId = c.req.param('id');
  const body = await c.req.json<{
    deviceIdentifier?: string;
    key?: string;
    masterPasswordHash?: string;
    requestApproved?: boolean;
  }>();
  const db = getDb(c.env);

  const request = await db.select().from(authRequests)
    .where(and(eq(authRequests.id, requestId), eq(authRequests.userId, userId)))
    .get();
  if (!request) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Record not found or user uuid does not match' }, 404);
  }

  // Only a device belonging to this user may answer the request.
  const approvingDevice = await db.select().from(devices)
    .where(and(eq(devices.userId, userId), eq(devices.identifier, body.deviceIdentifier ?? '')))
    .get();
  if (!approvingDevice) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Device verification failed' }, 400);
  }

  if (request.approved !== null) {
    return c.json({ error: 'An authentication request with the same device already exists' }, 400);
  }

  if (body.requestApproved) {
    await db.update(authRequests).set({
      approved: 1,
      key: body.key ?? null,
      masterPasswordHash: body.masterPasswordHash ?? null,
      approvalDate: Math.floor(Date.now() / 1000),
      responseDeviceId: approvingDevice.id,
    }).where(eq(authRequests.id, requestId)).run();

    // The requesting device is listening on the anonymous hub, keyed by the
    // request id; the approving devices get the same news on the user hub.
    await notifyAnonymous(c.env, requestId, {
      Type: 16, // AuthRequestResponse
      Payload: { Id: requestId, UserId: userId },
      UserId: userId,
    });
    await notifyUser(c.env, userId, {
      Type: 16, // AuthRequestResponse
      Payload: { Id: requestId, UserId: userId },
      ContextId: approvingDevice.id,
    });
  } else {
    await db.delete(authRequests).where(eq(authRequests.id, requestId)).run();
  }

  const updated = await db.select().from(authRequests).where(eq(authRequests.id, requestId)).get();
  return c.json(updated ? serializeAuthRequest(updated, c.env) : {});
});

/**
 * GET /:id/response?code= - the requesting device polls for the answer
 */
authRequestsRouter.get('/:id/response', rateLimitMiddleware('unauthenticated'), async (c) => {
  const requestId = c.req.param('id');
  const code = c.req.query('code') ?? '';
  const db = getDb(c.env);

  const request = await db.select().from(authRequests).where(eq(authRequests.id, requestId)).get();
  if (!request) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'User not found' }, 404);
  }

  if (request.authRequestType !== clientDeviceType(c)
    || request.requestIp !== getClientIp(c)
    || !(await checkAccessCode(request.accessCode, code))) {
    return c.json({ error: 'AuthRequest doesn\'t exist', error_description: 'Invalid device, IP or code' }, 400);
  }

  return c.json(serializeAuthRequest(request, c.env));
});

export default authRequestsRouter;
