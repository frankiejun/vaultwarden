import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { Miniflare } from 'miniflare';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { masterPasswordHash, storedPassword } from './password-helper.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const script = await readFile(join(root, '.test-build/test-worker.js'), 'utf8');

let mf;
let keyPair;
let publicJwk;
let privateJwk;

async function sql(query, ...params) {
  const response = await mf.dispatchFetch('http://localhost/__test/query', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sql: query, params }),
  });
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

async function request(path, { method = 'GET', body, token: authToken, ip = '203.0.113.99', headers = {} } = {}) {
  return mf.dispatchFetch(`http://localhost${path}`, {
    method,
    headers: {
      'content-type': 'application/json',
      'cf-connecting-ip': ip,
      ...(authToken ? { authorization: `Bearer ${authToken}` } : {}),
      ...headers,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}

async function token(userId, email = `${userId}@example.com`) {
  return new SignJWT({ sub: userId, email, iss: 'https://vaultwarden.com' })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(privateJwk);
}

before(async () => {
  keyPair = await generateKeyPair('RS256');
  publicJwk = await exportJWK(keyPair.publicKey);
  privateJwk = await exportJWK(keyPair.privateKey);

  mf = new Miniflare({
    workers: [{
      config: {
        name: 'vaultwarden-probe',
        compatibilityDate: '2026-06-02',
        compatibilityFlags: ['nodejs_compat'],
        manifest: { mainModule: 'index.js', modules: { 'index.js': { type: 'esm', contents: script } } },
        env: {
          DOMAIN: { type: 'text', value: 'https://vault.example.com' },
          ADMIN_TOKEN: { type: 'text', value: 'test-admin-token' },
          KV: { type: 'kv', id: 'probe-kv' },
          DB: { type: 'd1', id: 'probe-db' },
          R2: { type: 'r2', name: 'probe-r2' },
          NOTIFICATIONS: { type: 'durable-object', worker: 'vaultwarden-probe', exportName: 'NotificationDO' },
          LOGIN_RATE_LIMITER: { type: 'rate-limit', namespace: 'probe-login', simple: { limit: 50, period: 60 } },
          UNAUTHENTICATED_RATE_LIMITER: { type: 'rate-limit', namespace: 'probe-unauth', simple: { limit: 50, period: 60 } },
          ADMIN_RATE_LIMITER: { type: 'rate-limit', namespace: 'probe-admin', simple: { limit: 50, period: 60 } },
        },
        exports: { NotificationDO: { type: 'durable-object', storage: 'sqlite' } },
      },
    }],
  });
  await mf.dispatchFetch('http://localhost/__test/seed-jwt', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ publicJwk, privateJwk }),
  });

  // The 2FA state is computed from the twofactor rows, as upstream does, so
  // the probe gives one account a real method and leaves the others without.
  await sql(`INSERT INTO users (id, email, name, password_hash) VALUES
    ('u-2fa', 'u2fa@example.com', 'Two Fa', ?),
    ('u-plain', 'uplain@example.com', 'Plain', ?),
    ('u-null', 'unull@example.com', 'Null Tfa', ?)`,
    storedPassword('correct horse battery staple', 'u2fa@example.com'),
    storedPassword('correct horse battery staple', 'uplain@example.com'),
    storedPassword('correct horse battery staple', 'unull@example.com'));
  await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
    VALUES ('u-2fa-auth', 'u-2fa', 'Authenticator', 0, 1, 'JBSWY3DPEHPK3PXP', 0)`);
});

after(async () => { await mf?.dispose(); });

describe('PROBE: accounts profile twoFactorEnabled', () => {
  it('reports the column value', async () => {
    const t = await token('u-2fa');
    const res = await request('/api/accounts/profile', { token: t });
    console.log('PROBE accounts/profile u-2fa =>', res.status, JSON.stringify(await res.clone().json()).slice(0, 400));
  });
  it('reports null-tfa user as undefined', async () => {
    const t = await token('u-null');
    const res = await request('/api/accounts/profile', { token: t });
    console.log('PROBE accounts/profile u-null =>', res.status, JSON.stringify(await res.clone().json()).slice(0, 400));
  });
});

describe('PROBE: admin users', () => {
  it('lists users', async () => {
    const res = await request('/admin/api/users?page=1&size=25', { headers: { authorization: 'Bearer test-admin-token' } });
    console.log('PROBE admin users =>', res.status, JSON.stringify(await res.clone().json()).slice(0, 900));
  });
  it('gets one user', async () => {
    const res = await request('/admin/api/users/u-2fa', { headers: { authorization: 'Bearer test-admin-token' } });
    console.log('PROBE admin user detail =>', res.status, JSON.stringify(await res.clone().json()).slice(0, 500));
  });
});

describe('PROBE: identity login enabled semantics', () => {
  it('password login when users.enabled column does not exist (parse yields undefined)', async () => {
    const res = await request('/identity/connect/token', {
      method: 'POST',
      ip: '203.0.113.77',
      body: { grant_type: 'password', username: 'uplain@example.com', password: masterPasswordHash('correct horse battery staple', 'uplain@example.com'), deviceIdentifier: 'probe-dev', deviceType: '8', deviceName: 'probe' },
    });
    console.log('PROBE identity password login (no enabled col) =>', res.status, JSON.stringify(await res.clone().json()).slice(0, 500));
  });
  it('shows users row shape from raw SQL', async () => {
    const rows = await sql(`SELECT * FROM users WHERE id = 'u-2fa'`);
    console.log('PROBE raw users row keys =>', JSON.stringify(Object.keys(rows.results?.[0] || rows)));
    console.log('PROBE raw users row =>', JSON.stringify(rows.results?.[0] || rows));
  });
});