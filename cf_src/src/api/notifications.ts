/**
 * The realtime notification hub.
 *
 * The clients keep a WebSocket open to `/notifications/hub` and, once
 * connected, expect the server to tell them when something changed instead of
 * polling. The wire format is ASP.NET SignalR's MessagePack protocol: every
 * frame is a varint length followed by a MessagePack value, and the handshake
 * is the text `{"protocol":"messagepack","version":1}` ended by 0x1e, answered
 * with `{}` ended by 0x1e. Upstream speaks the same protocol
 * (src/api/notifications.rs:140).
 *
 * One Durable Object per user holds that user's sockets, so a message sent
 * from a request handler reaches every device the user has open. The
 * anonymous hub, keyed by an auth request id, does the same for a device that
 * is still waiting to be approved.
 *
 * The encoder below covers only what a notification frame contains — arrays,
 * maps, strings, integers, booleans, nil and a timestamp — which keeps this
 * file from carrying a full MessagePack library.
 */
import { Env } from '../env';

// ---------------------------------------------------------------------------
// MessagePack
// ---------------------------------------------------------------------------

/** A value that is written as a MessagePack timestamp rather than a number. */
export interface TimestampValue {
  __timestamp: number;
}

/** Wrap seconds as a MessagePack timestamp, matching upstream's `serialize_date`. */
export function timestamp(seconds: number): TimestampValue {
  return { __timestamp: seconds };
}

type Encodable =
  | null
  | boolean
  | number
  | string
  | TimestampValue
  | Encodable[]
  | { [key: string]: Encodable };

function encode(value: Encodable, out: number[]): void {
  if (value === null || value === undefined) {
    out.push(0xc0);
    return;
  }
  if (typeof value === 'boolean') {
    out.push(value ? 0xc3 : 0xc2);
    return;
  }
  if (typeof value === 'number') {
    encodeInteger(value, out);
    return;
  }
  if (typeof value === 'string') {
    encodeString(value, out);
    return;
  }
  if (Array.isArray(value)) {
    encodeArrayHeader(value.length, out);
    for (const item of value) encode(item, out);
    return;
  }
  const timestampValue = value as Partial<TimestampValue>;
  if (typeof value === 'object' && typeof timestampValue.__timestamp === 'number') {
    // fixext8 with type -1: [nanos(34) | seconds(30)] as a big-endian u64.
    const seconds = Math.max(0, Math.floor(timestampValue.__timestamp));
    const data = (BigInt(0) << 34n) | BigInt(seconds);
    out.push(0xd7, 0xff);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((data >> shift) & 0xffn));
    }
    return;
  }
  const map = value as { [key: string]: Encodable };
  const keys = Object.keys(map);
  encodeMapHeader(keys.length, out);
  for (const key of keys) {
    encodeString(key, out);
    encode(map[key] as Encodable, out);
  }
}

function encodeInteger(value: number, out: number[]): void {
  if (Number.isInteger(value)) {
    if (value >= 0 && value <= 0x7f) {
      out.push(value);
      return;
    }
    if (value < 0 && value >= -32) {
      out.push(0xe0 | (value + 32));
      return;
    }
    if (value >= 0) {
      if (value <= 0xff) out.push(0xcc, value);
      else if (value <= 0xffff) out.push(0xcd, (value >> 8) & 0xff, value & 0xff);
      else if (value <= 0xffffffff) {
        out.push(0xce, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
      } else {
        const big = BigInt(value);
        out.push(0xcf);
        for (let shift = 56n; shift >= 0n; shift -= 8n) out.push(Number((big >> shift) & 0xffn));
      }
      return;
    }
    if (value >= -0x80) out.push(0xd0, value & 0xff);
    else if (value >= -0x8000) out.push(0xd1, (value >> 8) & 0xff, value & 0xff);
    else out.push(0xd2, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
    return;
  }
  // A float, which notifications do not use but clients tolerate.
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, value, false);
  out.push(0xcb);
  for (let i = 0; i < 8; i++) out.push(view.getUint8(i));
}

function encodeString(value: string, out: number[]): void {
  const bytes = new TextEncoder().encode(value);
  const length = bytes.length;
  if (length < 32) out.push(0xa0 | length);
  else if (length <= 0xff) out.push(0xd9, length);
  else if (length <= 0xffff) out.push(0xda, (length >> 8) & 0xff, length & 0xff);
  else out.push(0xdb, (length >>> 24) & 0xff, (length >>> 16) & 0xff, (length >>> 8) & 0xff, length & 0xff);
  for (const byte of bytes) out.push(byte);
}

function encodeArrayHeader(length: number, out: number[]): void {
  if (length < 16) out.push(0x90 | length);
  else if (length <= 0xffff) out.push(0xdc, (length >> 8) & 0xff, length & 0xff);
  else out.push(0xdd, (length >>> 24) & 0xff, (length >>> 16) & 0xff, (length >>> 8) & 0xff, length & 0xff);
}

function encodeMapHeader(length: number, out: number[]): void {
  if (length < 16) out.push(0x80 | length);
  else if (length <= 0xffff) out.push(0xde, (length >> 8) & 0xff, length & 0xff);
  else out.push(0xdf, (length >>> 24) & 0xff, (length >>> 16) & 0xff, (length >>> 8) & 0xff, length & 0xff);
}

/** Prefix a payload with its varint length, as SignalR frames are framed. */
function frame(payload: Uint8Array): Uint8Array {
  let size = payload.length;
  const lengthBytes: number[] = [];
  for (;;) {
    let part = size & 0x7f;
    size >>>= 7;
    if (size > 0) part |= 0x80;
    lengthBytes.push(part);
    if (size === 0) break;
  }
  const result = new Uint8Array(lengthBytes.length + payload.length);
  result.set(lengthBytes, 0);
  result.set(payload, lengthBytes.length);
  return result;
}

/** A SignalR `ReceiveMessage` invocation carrying one notification. */
export function notificationFrame(message: NotificationMessage): Uint8Array {
  const value: Encodable = [
    1, // MessageType.Invocation
    {},
    null, // no invocation id
    'ReceiveMessage',
    [
      {
        ContextId: message.ContextId ?? null,
        Type: message.Type,
        Payload: message.Payload as Encodable,
      },
    ],
  ];
  const out: number[] = [];
  encode(value, out);
  return frame(Uint8Array.from(out));
}

/** A SignalR completion for the anonymous hub, whose target is misspelled upstream. */
export function anonymousNotificationFrame(message: NotificationMessage): Uint8Array {
  const value: Encodable = [
    1,
    {},
    null,
    'AuthRequestResponseRecieved',
    [
      {
        Type: message.Type,
        Payload: message.Payload as Encodable,
        UserId: message.UserId ?? null,
      },
    ],
  ];
  const out: number[] = [];
  encode(value, out);
  return frame(Uint8Array.from(out));
}

// ---------------------------------------------------------------------------
// The messages the rest of the server sends
// ---------------------------------------------------------------------------

/** A notification to deliver to every open device of a user. */
export interface NotificationMessage {
  /** The client-side update type, upstream's `UpdateType`. */
  Type: number;
  /** The payload map the client reads. */
  Payload: Record<string, unknown>;
  /** The device that caused the change, if any. */
  ContextId?: string | null;
  /** Only used by the anonymous hub. */
  UserId?: string | null;
}

/** The client-side update types, copied from upstream's `UpdateType`. */
export const UpdateType = {
  SyncCipherUpdate: 0,
  SyncCipherCreate: 1,
  SyncLoginDelete: 2,
  SyncFolderDelete: 3,
  SyncCiphers: 4,
  SyncVault: 5,
  SyncOrgKeys: 6,
  SyncFolderCreate: 7,
  SyncFolderUpdate: 8,
  SyncSettings: 10,
  LogOut: 11,
  SyncSendCreate: 12,
  SyncSendUpdate: 13,
  SyncSendDelete: 14,
  AuthRequest: 15,
  AuthRequestResponse: 16,
} as const;

/** The variable-length handshake protocol the clients send. */
const INITIAL_MESSAGE = JSON.stringify({ protocol: 'messagepack', version: 1 });

/** A SignalR ping frame: length 2, then `[6]`. */
const PING_FRAME = Uint8Array.from([0x02, 0x91, 0x06]);

/** How often a ping goes out, matching upstream's `WS_PING_INTERVAL`. */
const PING_INTERVAL_MS = 15_000;

/**
 * One user's notification surface, or one pending auth request's.
 *
 * Sockets are accepted with the hibernation API, so the object can be evicted
 * while the connection stays open; `getWebSockets()` brings them back. Messages
 * from the rest of the server arrive on `/send`.
 */
export class NotificationDO {
  protected state: DurableObjectState;

  constructor(state: DurableObjectState, _env: unknown) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/send') {
      return this.send(request);
    }
    if (url.pathname === '/connections') {
      return Response.json({ count: this.state.getWebSockets().length });
    }
    if (url.pathname === '/ws' || url.pathname === '/hub' || url.pathname === '/anonymous-hub') {
      return this.upgrade(request);
    }
    return new Response('Not found', { status: 404 });
  }

  private upgrade(request: Request): Response {
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    this.state.acceptWebSocket(server);
    void this.state.storage.setAlarm(Date.now() + PING_INTERVAL_MS);
    return new Response(null, { status: 101, webSocket: client });
  }

  /** Encode one message and write it to every socket. */
  protected broadcast(frame: Uint8Array): number {
    let sent = 0;
    for (const ws of this.state.getWebSockets()) {
      try {
        ws.send(frame);
        sent++;
      } catch {
        // A socket that is closing refuses the write; the platform will drop it.
      }
    }
    return sent;
  }

  /** The frame for a message; the anonymous hub overrides this. */
  protected encode(message: NotificationMessage): Uint8Array {
    return notificationFrame(message);
  }

  /** POST /send — the rest of the server asking to deliver a notification. */
  private async send(request: Request): Promise<Response> {
    const message = await request.json<NotificationMessage>();
    return Response.json({ sent: this.broadcast(this.encode(message)) });
  }

  /** A frame from a client: the handshake, a ping, or something to ignore. */
  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message === 'string') {
      const text = message.endsWith('\x1e') ? message.slice(0, -1) : message;
      if (text === INITIAL_MESSAGE) {
        ws.send('{}\x1e');
      }
      return;
    }
    const bytes = new Uint8Array(message);
    if (bytes.length === PING_FRAME.length && bytes.every((byte, index) => byte === PING_FRAME[index])) {
      ws.send(PING_FRAME);
    }
  }

  /** Keep the connection alive from the server side until the last socket closes. */
  async alarm(): Promise<void> {
    const sockets = this.state.getWebSockets();
    if (sockets.length === 0) return;
    for (const ws of sockets) {
      try {
        ws.send(PING_FRAME);
      } catch {
        // Ignored; a dead socket is dropped by the platform.
      }
    }
    await this.state.storage.setAlarm(Date.now() + PING_INTERVAL_MS);
  }
}

/**
 * The anonymous hub, for a device that has not signed in yet.
 *
 * It sends the auth-request completion frame instead of a notification, and
 * bounds how many sockets one request may hold. An instance is chosen by the
 * Durable Object namespace's class name (`AnonymousNotificationDO` in
 * wrangler.toml), not inside `fetch`.
 */
export class AnonymousNotificationDO extends NotificationDO {
  constructor(state: DurableObjectState, env: unknown) {
    super(state, env);
  }

  protected override encode(message: NotificationMessage): Uint8Array {
    return anonymousNotificationFrame(message);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/anonymous-hub' && this.state.getWebSockets().length >= 25) {
      return new Response('Too many connections', { status: 429 });
    }
    return super.fetch(request);
  }
}

// ---------------------------------------------------------------------------
// Worker-side helpers
// ---------------------------------------------------------------------------

/** The Durable Object for a user's sockets. */
function userObject(env: Env, userId: string): DurableObjectStub {
  return env.NOTIFICATIONS.get(env.NOTIFICATIONS.idFromName(`user:${userId}`));
}

/** The Durable Object for an auth request's anonymous listeners. */
function anonymousObject(env: Env, requestId: string): DurableObjectStub {
  return env.NOTIFICATIONS.get(env.NOTIFICATIONS.idFromName(`anon:${requestId}`));
}

/**
 * Deliver a notification to every open device of a user.
 *
 * A failure to deliver is not an error for the caller: the clients still pick
 * the change up on their next sync.
 */
export async function notifyUser(env: Env, userId: string, message: NotificationMessage): Promise<void> {
  try {
    await userObject(env, userId).fetch('https://notification/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(message),
    });
  } catch (error) {
    console.error(JSON.stringify({ event: 'notification_failed', userId, type: message.Type, error: String(error) }));
  }
}

/** Deliver an auth-request answer to the anonymous listeners. */
export async function notifyAnonymous(env: Env, requestId: string, message: NotificationMessage): Promise<void> {
  try {
    await anonymousObject(env, requestId).fetch('https://notification/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(message),
    });
  } catch (error) {
    console.error(JSON.stringify({ event: 'anonymous_notification_failed', requestId, error: String(error) }));
  }
}

/**
 * Forward a WebSocket upgrade to the Durable Object that owns the user.
 *
 * The request is rebuilt with the path the object understands, because the
 * object is reached from `/notifications/hub` but serves `/hub`.
 */
export async function forwardUserSocket(env: Env, userId: string, request: Request): Promise<Response> {
  const url = new URL(request.url);
  const forwarded = new Request(`https://notification/hub${url.search}`, request);
  return userObject(env, userId).fetch(forwarded);
}

/** Forward a WebSocket upgrade to the Durable Object that owns the auth request. */
export async function forwardAnonymousSocket(env: Env, requestId: string, request: Request): Promise<Response> {
  const url = new URL(request.url);
  const forwarded = new Request(`https://notification/anonymous-hub${url.search}`, request);
  return anonymousObject(env, requestId).fetch(forwarded);
}
