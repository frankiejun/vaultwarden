import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { Env, Variables } from './env';
import { loadOrCreateRSAKeys, createAdminSessionToken, ADMIN_SESSION_EXPIRY } from './auth/jwt';
import { validateConfig, logUnsupportedFeatureFlags } from './config';
import { rateLimitMiddleware } from './auth/guards';
import { getClientIp, isValidAdminCookie, adminSessionCookie, isHttpsRequest, constantTimeStringEqual } from './util';
import { schemaStatements } from './db/init';
import { applyAppHeaders } from './api/web-vault';

// Import API routes
import identity from './api/identity';
import accounts from './api/accounts';
import ciphersRouter from './api/ciphers';
import orgsRouter, { collectionsRouter } from './api/organizations';
import orgAdminRouter from './api/org-admin';
import { sendsRouter, accessRouter } from './api/sends';
import foldersRouter from './api/folders';
import twoFactor from './api/two_factor';
import adminRouter from './api/admin';
import metaRouter from './api/meta';
import devicesRouter from './api/devices';
import authRequestsRouter from './api/auth-requests';
import usersRouter from './api/users';
import filesRouter from './api/files';
import webVaultRouter from './api/web-vault';
import { forwardUserSocket, forwardAnonymousSocket } from './api/notifications';
import { verifyJWT as verifyNotificationToken } from './auth/jwt';
import { renderLoginPage, renderSettingsPage, renderUsersPage, renderOrganizationsPage, renderDiagnosticsPage } from './api/admin-panel';
import { authMiddleware } from './auth/guards';
import { getDb } from './db';
import { users } from './db/schema';
import { eq } from 'drizzle-orm';
import { isMailEnabled } from './mail';
import { loadUserAccess } from './api/cipher-access';
import { buildSyncResponse, parseClientVersion } from './api/sync';
import { equivalentDomainsResponse, loadGlobalDomains } from './api/domains';

// Import Durable Object
export { NotificationDO, AnonymousNotificationDO } from './api/notifications';

// ============================================
// Database auto-migration for local development
// ============================================
async function initDatabase(db: D1Database): Promise<void> {
  // Check if users table exists
  const result = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").first();
  if (result) return; // Tables already exist

  console.log('Initializing database tables...');

  // The schema comes from migrations/0000_initial.sql, so there is only one
  // copy of it. The statements are sent as a batch: D1's exec() splits on
  // newlines, which would break the multi-line CREATE TABLE statements, and a
  // batch is one round trip instead of one per statement.
  await db.batch(schemaStatements.map((sql) => db.prepare(sql)));

  console.log('Database tables initialized successfully');
}

// Create the main Hono app
const app = new Hono<{ Bindings: Env; Variables: Variables }>();

// Workers has no startup hook; reject invalid configuration before serving any route.
let configChecked = false;
app.use('*', async (c, next) => {
  try {
    validateConfig(c.env);
    if (!configChecked) {
      configChecked = true;
      logUnsupportedFeatureFlags(c.env);
    }
  } catch (error) {
    console.error(JSON.stringify({ event: 'invalid_config', error: error instanceof Error ? error.message : String(error) }));
    return c.json({ error: 'Invalid worker configuration' }, 500);
  }
  await next();
});

// ============================================
// Database auto-initialization (runs once)
// ============================================
let dbInitialized = false;
app.use('*', async (c, next) => {
  if (!dbInitialized && c.env.DB) {
    try {
      await initDatabase(c.env.DB);
      dbInitialized = true;
    } catch (error) {
      console.error('Database init error:', error);
    }
  }
  await next();
});

// ============================================
// Global Middleware
// ============================================

// CORS - allow Bitwarden clients. The extension sends X-Device-Identifier and
// X-Request-Email on /api/devices/knowndevice, X-Device-Identifier on requests
// without a session, and Bitwarden-Client-Version / Is-Prerelease on others, so
// a fixed list would keep hitting new ones. Upstream answers a preflight by
// echoing the requested header names (src/util.rs:186-199); with no
// `allowHeaders` option Hono does the same.
app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  exposeHeaders: ['X-Frame-Options'],
  maxAge: 86400,
}));

// Security headers
//
// The policy lives in src/api/web-vault.ts alongside the static routes, because
// upstream applies it as a fairing over every response (src/util.rs:28-140). It
// is applied to all paths here, including the API, and gives the Web Vault's
// `*-connector.html` pages the exception that lets the clients open them in
// popups.
app.use('*', async (c, next) => {
  await next();
  applyAppHeaders(c.res.headers, c.req.path);
  c.header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  // Upstream keeps the uncacheable default and lets static routes override it;
  // applyAppHeaders only sets Cache-Control when the route has not chosen one.
  if (!c.res.headers.has('Cache-Control')) {
    c.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    c.header('Pragma', 'no-cache');
  }
});

// Request logging
app.use('*', async (c, next) => {
  const start = Date.now();
  await next();
  const duration = Date.now() - start;
  console.log(JSON.stringify({
    event: 'request',
    method: c.req.method,
    path: c.req.path,
    status: c.res.status,
    durationMs: duration,
    ip: getClientIp(c),
  }));
});

// ============================================
// Health check
// ============================================
app.get('/alive', (c) => c.text('OK'));

// ============================================
// Web Vault
//
// The official Bitwarden Web Vault is served from Workers Static Assets; the
// routes below mount its static handlers. They are registered after the API
// routers so their catch-all never swallows `/api`, `/identity`, `/admin` or
// `/notifications`.
//
// The previous built-in pages are gone: `/` used to return a JSON endpoint
// list (replaced by `/api/config`), and `/login` and `/register` were inline
// forms that could not create the account keys or unlock the vault the way the
// Web Vault does. Old links redirect to the vault rather than 404.
// ============================================
app.get('/login', (c) => c.redirect('/', 302));
app.get('/register', (c) => c.redirect('/', 302));

// ============================================
// Identity routes (authentication)
// ============================================
app.route('/identity', identity);

// ============================================
// API routes (require auth)
// ============================================
app.route('/api/accounts', accounts);
app.route('/api/two-factor', twoFactor);
app.route('/api/ciphers', ciphersRouter);
// Both routers share the prefix. The older one handles `/` and `/:id` (list,
// read, create, update, delete, collections); it has no handler for `users`,
// `policies` or `groups`, so those fall through to the Admin Console router.
app.route('/api/organizations', orgsRouter);
app.route('/api/organizations', orgAdminRouter);
app.route('/api/collections', collectionsRouter);

// File downloads (attachments and Send files), reached with a short-lived
// token in the query string rather than an access token. `/api/sends/:id/:fileId`
// is registered before the sends router so its catch-all `/:id` never reads a
// file download as a send id.
app.route('/', filesRouter);

// Public send access (no auth required). It is mounted before the send router
// because that router's `use('*')` guard would otherwise answer these routes
// first and reject the bearer they carry (a Send access token, not a session).
app.route('/api/sends', accessRouter);
app.route('/api/sends', sendsRouter);

app.route('/api/folders', foldersRouter);
app.route('/api/devices', devicesRouter);
app.route('/api/auth-requests', authRequestsRouter);
app.route('/api/users', usersRouter);

// The unauthenticated metadata endpoints: /api/config, /api/now, /api/version.
app.route('/api', metaRouter);

// ============================================
// Realtime notifications (SignalR MessagePack WebSocket)
// ============================================
//
// `/notifications/hub` takes a signed-in device's access token, either in the
// query string or as a Bearer header, and hands the socket to the Durable
// Object that owns that user. `/notifications/anonymous-hub` takes the id of
// an unresolved auth request, so its requesting device hears the answer.
app.get('/notifications/hub', async (c) => {
  if (c.req.header('Upgrade') !== 'websocket') {
    return c.json({ error: 'Expected WebSocket' }, 426);
  }
  const headerToken = c.req.header('Authorization')?.replace(/^Bearer /, '');
  const token = c.req.query('access_token') || headerToken || '';
  try {
    const keyPair = await loadOrCreateRSAKeys(c.env.KV);
    const payload = await verifyNotificationToken(token, keyPair.publicKey);
    if (!payload.sub || typeof payload.sub !== 'string') {
      return c.json({ error: 'Invalid token' }, 401);
    }
    return forwardUserSocket(c.env, payload.sub, c.req.raw);
  } catch {
    return c.json({ error: 'Invalid token' }, 401);
  }
});

app.get('/notifications/anonymous-hub', async (c) => {
  if (c.req.header('Upgrade') !== 'websocket') {
    return c.json({ error: 'Expected WebSocket' }, 426);
  }
  const token = c.req.query('token') || '';
  if (!token) {
    return c.json({ error: 'Invalid token' }, 401);
  }
  return forwardAnonymousSocket(c.env, token, c.req.raw);
});

// ============================================
// Sync endpoint (Bitwarden clients use this)
// ============================================
//
// Upstream's handler is behind its login check (src/api/core/ciphers.rs:127);
// this one is the only /api route mounted here rather than in a router, so it
// carries the same middleware itself.
app.get('/api/sync', authMiddleware(), async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const user = await db.select().from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 401);
  }

  const access = await loadUserAccess(db, userId);
  return c.json(await buildSyncResponse(
    db,
    user,
    access,
    isMailEnabled(c.env),
    loadGlobalDomains(),
    parseClientVersion(c.req.header('Bitwarden-Client-Version') ?? null),
    c.req.query('excludeDomains') === 'true',
  ));
});

/**
 * GET /api/settings/domains - The equivalent-domain settings
 *
 * Upstream's `get_eq_domains` with the excluded global groups kept, marked
 * (src/api/core/mod.rs:79).
 */
app.get('/api/settings/domains', authMiddleware(), async (c) => {
  const userId = c.get('userId');
  const db = getDb(c.env);

  const user = await db.select({
    equivalentDomains: users.equivalentDomains,
    excludedGlobals: users.excludedGlobals,
  }).from(users).where(eq(users.id, userId)).get();
  if (!user) {
    return c.json({ error: 'User not found' }, 401);
  }

  return c.json(equivalentDomainsResponse(user, loadGlobalDomains(), false));
});

// ============================================
// Admin panel
// ============================================
// The pages share the same VW_ADMIN cookie the admin API accepts. A page
// without a valid session is answered with the login form, which posts to
// /admin/login below; the cookie it sets from then on carries the session.
app.get('/admin', async (c) => {
  if (!(await isValidAdminCookie(c.req.header('Cookie'), c.env))) {
    return c.html(renderLoginPage());
  }
  return c.html(await renderSettingsPage(c.env));
});

app.get('/admin/users', async (c) => {
  if (!(await isValidAdminCookie(c.req.header('Cookie'), c.env))) {
    return c.redirect('/admin', 302);
  }
  return c.html(renderUsersPage());
});

app.get('/admin/organizations', async (c) => {
  if (!(await isValidAdminCookie(c.req.header('Cookie'), c.env))) {
    return c.redirect('/admin', 302);
  }
  return c.html(renderOrganizationsPage());
});

app.get('/admin/diagnostics', async (c) => {
  if (!(await isValidAdminCookie(c.req.header('Cookie'), c.env))) {
    return c.redirect('/admin', 302);
  }
  return c.html(renderDiagnosticsPage());
});

app.post('/admin/login', rateLimitMiddleware('admin'), async (c) => {
  // The panel posts a form; a JSON body is accepted too, so scripted logins
  // still work. Either way the answer is a session cookie or a 401.
  const isJson = (c.req.header('content-type') || '').includes('application/json');
  let token = '';
  let redirect = '';
  if (isJson) {
    const body = await c.req.json<{ token?: string; redirect?: string }>();
    token = body.token ?? '';
    redirect = body.redirect ?? '';
  } else {
    const body = await c.req.parseBody();
    token = typeof body.token === 'string' ? body.token : '';
    redirect = typeof body.redirect === 'string' ? body.redirect : '';
  }

  if (c.env.ADMIN_TOKEN && constantTimeStringEqual(token, c.env.ADMIN_TOKEN)) {
    const keyPair = await loadOrCreateRSAKeys(c.env.KV);
    const sessionToken = await createAdminSessionToken(keyPair.privateKey);
    c.header('set-cookie', adminSessionCookie(sessionToken, ADMIN_SESSION_EXPIRY, isHttpsRequest(c)));
    if (isJson) return c.json({ success: true });
    // Only a same-origin path is followed, never a URL that would take the
    // freshly signed-in browser somewhere else.
    const target = redirect.startsWith('/') && !redirect.startsWith('//') ? redirect : '/admin';
    return c.redirect(target, 302);
  }

  if (isJson) return c.json({ error: 'Invalid token' }, 401);
  // A wrong token goes back to the form with the reason, so a browser does not
  // end up on a page of JSON.
  return c.html(renderLoginPage({ error: 'Invalid admin token, please try again.', redirect }), 401);
});

app.get('/admin/logout', (c) => {
  // Expire the session cookie immediately, so the browser stops sending it.
  c.header('set-cookie', adminSessionCookie('', 0, isHttpsRequest(c)));
  return c.redirect('/admin', 302);
});

// ============================================
// Admin API (Bearer token / cookie auth inside)
// Mounted after the admin pages so the
// sub-router's auth middleware cannot capture them.
// ============================================
app.route('/admin', adminRouter);

// ============================================
// Web Vault static files (last)
//
// The router's catch-all takes every GET that the API, identity, admin and
// notifications routers did not answer. Its handlers never match an API path,
// since those are registered above; a request the vault does not know is
// answered with its 404 page only for browser navigations, while anything else
// keeps the JSON 404 below.
// ============================================
app.route('/', webVaultRouter);

// ============================================
// 404 handler
// ============================================
app.notFound((c) => {
  return c.json({ error: 'Not found' }, 404);
});

// ============================================
// Error handler
// ============================================
app.onError((err, c) => {
  console.error('Unhandled error:', err);
  return c.json({ error: 'Internal server error' }, 500);
});

// ============================================
// Cron handler for scheduled tasks
// ============================================
async function handleScheduled(event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
  const cron = event.cron;
  console.log(`Cron triggered: ${cron}`);

  // Get database connection
  const { getDb } = await import('./db');
  const db = getDb(env);

  if (cron === '0 * * * *') {
    // Hourly tasks
    await purgeExpiredSends(db, env);
  } else if (cron === '0 0 * * *') {
    // Daily tasks
    await purgeDeletedCiphers(db, env);
    await cleanupEvents(db);
  }
}

async function purgeExpiredSends(db: any, env: Env) {
  const { sends } = await import('./db/schema');
  const { sql } = await import('drizzle-orm');
  const { deleteSendFile } = await import('./api/send-files');
  const now = Math.floor(Date.now() / 1000);

  // A Send is gone once its deletion date has passed, whether it expired on
  // its own or was deleted (deleting sets the date to now). A file Send's
  // bytes go with it.
  const expired = await db.select().from(sends)
    .where(sql`${sends.deletionDate} IS NOT NULL AND ${sends.deletionDate} > 0 AND ${sends.deletionDate} < ${now}`)
    .all();
  for (const send of expired) {
    await deleteSendFile(env, send);
  }
  await db.delete(sends)
    .where(sql`${sends.deletionDate} IS NOT NULL AND ${sends.deletionDate} > 0 AND ${sends.deletionDate} < ${now}`)
    .run();

  console.log('Purged expired sends');
}

async function purgeDeletedCiphers(db: any, env: Env) {
  const { ciphers, attachments } = await import('./db/schema');
  const { and, eq, sql } = await import('drizzle-orm');
  const { deleteAttachmentFile } = await import('./api/attachments');
  const now = Math.floor(Date.now() / 1000);
  const thirtyDaysAgo = now - (30 * 24 * 60 * 60);

  // The items, their attachment rows and their files all go together.
  const doomed = await db.select({ id: ciphers.id }).from(ciphers)
    .where(and(
      sql`${ciphers.deletedDate} IS NOT NULL AND ${ciphers.deletedDate} > 0 AND ${ciphers.deletedDate} < ${thirtyDaysAgo}`
    ))
    .all();
  for (const cipher of doomed) {
    const files = await db.select({ id: attachments.id }).from(attachments)
      .where(eq(attachments.cipherId, cipher.id)).all();
    for (const file of files) {
      await deleteAttachmentFile(env, cipher.id, file.id);
    }
    await db.delete(attachments).where(eq(attachments.cipherId, cipher.id)).run();
  }
  await db.delete(ciphers)
    .where(and(
      sql`${ciphers.deletedDate} IS NOT NULL AND ${ciphers.deletedDate} > 0 AND ${ciphers.deletedDate} < ${thirtyDaysAgo}`
    ))
    .run();

  console.log('Purged old deleted ciphers');
}

async function cleanupEvents(db: any) {
  const { event } = await import('./db/schema');
  const { sql } = await import('drizzle-orm');
  const ninetyDaysAgo = Math.floor(Date.now() / 1000) - (90 * 24 * 60 * 60);

  await db.delete(event)
    .where(sql`${event.date} < ${ninetyDaysAgo}`)
    .run();

  console.log('Cleaned up old events');
}

// ============================================
// Export
// ============================================
export default {
  fetch: app.fetch,
  scheduled: handleScheduled,
};
