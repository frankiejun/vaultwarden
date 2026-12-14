/**
 * `GET /api/devices`, `GET /api/devices/identifier/:id` and
 * `GET /api/devices/knowndevice`.
 *
 * Upstream (src/api/core/accounts.rs:2376) lists the user's devices, each with
 * any auth request that is pending for it, and returns one device on its own.
 * `knowndevice` is the one unauthenticated route: the login form asks it,
 * before there is a session, whether this browser has logged in before.
 */
import { Hono } from 'hono';
import { Env, Variables } from '../env';
import { authMiddleware } from '../auth/guards';
import { getDb } from '../db';
import { authRequests, devices, users } from '../db/schema';
import { and, desc, eq, isNull, sql } from 'drizzle-orm';
import { formatDateMicros } from '../util';

const devicesRouter = new Hono<{ Bindings: Env; Variables: Variables }>();

/**
 * GET /api/devices/knowndevice — whether this device has logged this account
 * in before.
 *
 * Registered before the auth middleware below, because the login form asks it
 * before there is a session. The address arrives URL-safe base64 in
 * `X-Request-Email` and the device in `X-Device-Identifier` (upstream's
 * `KnownDevice` request guard, src/api/core/accounts.rs:2334).
 */
devicesRouter.get('/knowndevice', async (c) => {
  const encoded = c.req.header('X-Request-Email');
  if (!encoded) {
    return c.json({ error: 'X-Request-Email value is required' }, 400);
  }
  // Controlled clients send padded base64 since 2026.2.1; padding is ignored.
  let email: string;
  try {
    email = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(decodeBase64Url(encoded));
  } catch {
    return c.json({ error: 'X-Request-Email value failed to decode as base64url' }, 400);
  }
  const identifier = c.req.header('X-Device-Identifier');
  if (!identifier) {
    return c.json({ error: 'X-Device-Identifier value is required' }, 400);
  }

  const db = getDb(c.env);
  const user = await db.select({ id: users.id })
    .from(users).where(eq(users.email, email.trim().toLowerCase())).get();
  if (!user) {
    return c.json(false);
  }

  const device = await db.select({ id: devices.id })
    .from(devices)
    .where(and(eq(devices.userId, user.id), eq(devices.identifier, identifier)))
    .get();
  return c.json(device !== undefined);
});

devicesRouter.use('*', authMiddleware());

/** Decode URL-safe base64, with or without the trailing padding. */
function decodeBase64Url(value: string): Uint8Array {
  const padded = value.trim().replace(/=+$/, '');
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** A device as the clients expect it (upstream's `Device::to_json`). */
function serializeDevice(device: typeof devices.$inferSelect): Record<string, unknown> {
  return {
    id: device.id,
    name: device.name,
    type: device.type,
    identifier: device.id,
    creationDate: formatDateMicros(device.createdAt),
    isTrusted: false,
    object: 'device',
  };
}

/** The pending auth request for a device, or null (upstream's `to_json_for_pending_device`). */
function serializePendingAuthRequest(request: typeof authRequests.$inferSelect | null): Record<string, unknown> | null {
  if (!request) return null;
  return {
    id: request.id,
    creationDate: formatDateMicros(request.createdAt),
  };
}

/**
 * GET /api/devices - list the user's devices
 */
devicesRouter.get('/', async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const rows = await db.select().from(devices).where(eq(devices.userId, userId)).all();
  const pending = await db.select().from(authRequests)
    .where(and(eq(authRequests.userId, userId), isNull(authRequests.approved)))
    .orderBy(desc(authRequests.createdAt))
    .all();

  // The most recent pending request per device, as upstream's finder picks.
  const byDevice = new Map<string, typeof authRequests.$inferSelect>();
  for (const request of pending) {
    if (request.requestDeviceIdentifier && !byDevice.has(request.requestDeviceIdentifier)) {
      byDevice.set(request.requestDeviceIdentifier, request);
    }
  }

  return c.json({
    data: rows.map((device) => ({
      ...serializeDevice(device),
      devicePendingAuthRequest: serializePendingAuthRequest(byDevice.get(device.id) ?? null),
      encryptedPublicKey: null,
      encryptedUserKey: null,
    })),
    continuationToken: null,
    object: 'list',
  });
});

/**
 * GET /api/devices/identifier/:id - one of the user's devices
 */
devicesRouter.get('/identifier/:id', async (c) => {
  const userId = c.get('userId');
  const deviceId = c.req.param('id');
  const db = getDb(c.env);

  // The id is the device's identifier in the clients' view; accept either the
  // row id or the identifier the client registered with.
  const device = await db.select().from(devices)
    .where(and(
      eq(devices.userId, userId),
      sql`(${devices.id} = ${deviceId} OR ${devices.identifier} = ${deviceId})`,
    ))
    .get();

  if (!device) {
    return c.json({ error: 'No device found' }, 404);
  }

  return c.json(serializeDevice(device));
});

export default devicesRouter;
