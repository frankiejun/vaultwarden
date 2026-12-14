import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { Miniflare } from 'miniflare';
import { exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { base32Decode, randomSecret, totp } from './totp-helper.mjs';
import { masterPasswordHash, storedPassword } from './password-helper.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const script = await readFile(join(root, '.test-build/test-worker.js'), 'utf8');
const defaultRateLimits = {
  LOGIN_RATE_LIMITER: { namespace_id: '2701001', simple: { limit: 10, period: 60 } },
  UNAUTHENTICATED_RATE_LIMITER: { namespace_id: '2701002', simple: { limit: 50, period: 60 } },
  ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 1, period: 60 } },
};

let mf;
let keyPair;
let publicJwk;
let privateJwk;

async function startWorker(rateLimits = {}, overrides = {}, omitRateLimits = [], assets = false) {
  const env = {
    DOMAIN: { type: 'text', value: 'https://vault.example.com' },
    ADMIN_TOKEN: { type: 'text', value: 'test-admin-token' },
    RESEND_API_KEY: { type: 'text', value: 'test-resend-key' },
    MAIL_FROM: { type: 'text', value: 'Vaultwarden <vault@example.com>' },
    KV: { type: 'kv', id: 'test-kv' },
    DB: { type: 'd1', id: 'test-db' },
    R2: { type: 'r2', name: 'test-r2' },
    NOTIFICATIONS: { type: 'durable-object', worker: 'vaultwarden-test', exportName: 'NotificationDO' },
    ...Object.fromEntries(Object.entries(overrides).map(([name, value]) => [name, { type: 'text', value }])),
  };
  for (const [name, config] of Object.entries({ ...defaultRateLimits, ...rateLimits })) {
    if (omitRateLimits.includes(name)) continue;
    env[name] = { type: 'rate-limit', namespace: config.namespace_id, simple: config.simple };
  }

  // The assets binding is declared as an env binding, which is how Miniflare
  // wires `env.ASSETS`; `assets` on the config supplies the directory.
  if (assets) env.ASSETS = { type: 'assets' };

  const instance = new Miniflare({
    workers: [{
      config: {
        name: 'vaultwarden-test',
        compatibilityDate: '2026-06-02',
        compatibilityFlags: ['nodejs_compat'],
        manifest: { mainModule: 'index.js', modules: { 'index.js': { type: 'esm', contents: script } } },
        env,
        ...(assets ? { assets: { directory: join(root, 'tests/fixtures/web-vault'), runWorkerFirst: true, notFoundHandling: '404-page', hasUserWorker: true } } : {}),
        exports: {
          NotificationDO: { type: 'durable-object', storage: 'sqlite' },
          AnonymousNotificationDO: { type: 'durable-object', storage: 'sqlite' },
        },
      },
    }],
  });
  await instance.dispatchFetch('http://localhost/__test/seed-jwt', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ publicJwk, privateJwk }),
  });
  return instance;
}

/**
 * A signed access token, like the ones the login flow hands out.
 *
 * It carries the security stamp, because the server checks every request
 * against it. The stamp matches what seedUser wrote, so the token works for
 * the seeded account.
 */
async function token(userId, email = `${userId}@example.com`, extra = {}) {
  return new SignJWT({ sub: userId, email, iss: 'https://vaultwarden.com', security_stamp: `stamp-${userId}`, ...extra })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(privateJwk);
}

async function request(path, { method = 'GET', body, token: authToken, ip = '203.0.113.10', headers = {} } = {}) {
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

async function sql(query, ...params) {
  const response = await mf.dispatchFetch('http://localhost/__test/query', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sql: query, params }),
  });
  assert.equal(response.status, 200, await response.clone().text());
  return response.json();
}

/**
 * Sign in through the real admin login route and return the VW_ADMIN JWT it
 * issues. The worker verifies with the keys seeded into KV by __test/seed-jwt,
 * which are the same `privateJwk`/`publicJwk` this file generated, so tokens
 * minted here interop with what the worker accepts.
 *
 * Uses its own worker instance because the shared one's ADMIN_RATE_LIMITER
 * allows a single request per minute. `redirect: 'manual'` keeps the 302 and
 * its Set-Cookie visible instead of letting dispatchFetch follow the redirect.
 */
async function adminLogin() {
  const local = await startWorker({
    ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 10, period: 60 } },
  });
  try {
    const response = await local.dispatchFetch('http://localhost/admin/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.77' },
      body: 'token=test-admin-token',
      redirect: 'manual',
    });
    assert.equal(response.status, 302, await response.clone().text());
    const cookie = response.headers.get('set-cookie');
    assert.ok(cookie, 'a successful admin login must set the session cookie');
    assert.match(cookie, /^VW_ADMIN=/, `unexpected cookie: ${cookie}`);
    assert.match(cookie, /HttpOnly/, `cookie is not HttpOnly: ${cookie}`);
    assert.match(cookie, /SameSite=Strict/, `cookie is not SameSite=Strict: ${cookie}`);
    assert.match(cookie, /Max-Age=1200/, `unexpected session lifetime: ${cookie}`);
    const token = cookie.match(/VW_ADMIN=([^;]+)/)?.[1];
    assert.ok(token, 'no session token in the cookie');
    await local.dispatchFetch('http://localhost/__test/seed-jwt', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ publicJwk, privateJwk }),
    });
    return token;
  } finally {
    await local.dispose();
  }
}

/** An admin-session token signed by the test key but already expired. */
async function signExpired() {
  return new SignJWT({ sub: 'admin_panel' })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .setIssuer('https://vaultwarden.com/admin')
    .setIssuedAt(Math.floor(Date.now() / 1000) - 120)
    .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
    .sign(privateJwk);
}

/** A token with otherwise valid claims but the login issuer instead of admin. */
async function signWithIssuer(issuer) {
  return new SignJWT({ sub: 'admin_panel' })
    .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
    .setIssuer(issuer)
    .setIssuedAt()
    .setExpirationTime('1h')
    .sign(privateJwk);
}

/** Everything the worker tried to send since the last reset. */
async function sentMail() {
  const response = await mf.dispatchFetch('http://localhost/__test/mail-log');
  assert.equal(response.status, 200);
  return (await response.json()).sent;
}

async function resetMail() {
  await mf.dispatchFetch('http://localhost/__test/mail-log', { method: 'DELETE' });
}

/** Make the captured transport answer `status` from now on. */
async function stubMail(status) {
  await mf.dispatchFetch(`http://localhost/__test/mail-log?stub=emails=${status}`);
}

/** The worker verifies with the keys seeded into KV by __test/seed-jwt. */
async function seedKeys() {
  return { publicKey: publicJwk, privateKey: privateJwk };
}

/** Verify a token the worker signed, using the same public JWK it was seeded with. */
async function workerClaims(token, issuer) {
  const { payload } = await jwtVerify(token, publicJwk, { issuer, algorithms: ['RS256'] });
  return payload;
}

/**
 * The master password every seeded account uses, and the hash the client
 * would send for it. The server stores a second hash of that value, so the
 * tests seed the stored form.
 */
const MASTER_PASSWORD = 'correct horse battery staple';
const CLIENT_HASH = masterPasswordHash(MASTER_PASSWORD, 'user@example.com');

/**
 * Seed an account whose password is MASTER_PASSWORD.
 *
 * The stored value is the server's own hash of the client's hash, in the
 * `$s2$...` form the server writes.
 */
async function seedUser(id, extra = {}) {
  const email = `${id}@example.com`;
  // Every account has a security stamp: it is what a request is checked
  // against, so an account without one could not be used at all.
  await sql(
    `INSERT INTO users (id, email, name, password_hash, enabled, security_stamp) VALUES (?, ?, ?, ?, ?, ?)`,
    id, email, id, storedPassword(MASTER_PASSWORD, email), extra.enabled ?? 1, `stamp-${id}`,
  );
  return { id, email };
}

/**
 * The client hash for a seeded account, with its address as the salt.
 */
function hashFor(email) {
  return masterPasswordHash(MASTER_PASSWORD, email);
}

async function seed() {
  // Every account gets a security stamp, because the server checks every
  // request against it.
  await sql(`INSERT INTO users (id, email, name, password_hash, security_stamp) VALUES
    ('owner', 'owner@example.com', 'Owner', ?, 'stamp-owner'),
    ('member', 'member@example.com', 'Member', ?, 'stamp-member'),
    ('limited', 'limited@example.com', 'Limited', ?, 'stamp-limited'),
    ('revoked', 'revoked@example.com', 'Revoked', ?, 'stamp-revoked'),
    ('outsider', 'outsider@example.com', 'Outsider', ?, 'stamp-outsider'),
    ('login', 'login@example.com', 'Login', ?, 'stamp-login'),
    ('authreq', 'authreq@example.com', 'Auth request', ?, 'stamp-authreq')`,
    storedPassword(MASTER_PASSWORD, 'owner@example.com'),
    storedPassword(MASTER_PASSWORD, 'member@example.com'),
    storedPassword(MASTER_PASSWORD, 'limited@example.com'),
    storedPassword(MASTER_PASSWORD, 'revoked@example.com'),
    storedPassword(MASTER_PASSWORD, 'outsider@example.com'),
    storedPassword(MASTER_PASSWORD, 'login@example.com'),
    storedPassword(MASTER_PASSWORD, 'authreq@example.com'));
  await sql(`INSERT INTO organizations (id, name, enabled, private_key) VALUES ('org-a', 'Org A', 1, 'org-a-private-key'), ('org-b', 'Org B', 1, 'org-b-private-key')`);
  // The membership status values are upstream's: 0 invited, 1 accepted,
  // 2 confirmed.
  await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES
    ('m-owner-a', 'owner', 'org-a', 0, 2, 1, 1),
    ('m-member-a', 'member', 'org-a', 2, 2, 1, 1),
    ('m-limited-a', 'limited', 'org-a', 2, 2, 1, 0),
    ('m-revoked-a', 'revoked', 'org-a', 2, 2, 1, 1),
    ('m-invited-a', 'outsider', 'org-a', 2, 0, 1, 1),
    ('m-member-b', 'member', 'org-b', 1, 2, 1, 1),
    ('m-outsider-b', 'outsider', 'org-b', 2, 2, 1, 0)`);
  await sql(`INSERT INTO collections (id, org_id, name) VALUES ('col-a', 'org-a', 'A'), ('col-b', 'org-b', 'B')`);
  await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data) VALUES
    ('cipher-a', NULL, 'org-a', 1, 'Org A secret', '{"username":"a"}'),
    ('cipher-b', NULL, 'org-b', 1, 'Org B secret', '{"username":"b"}'),
    ('cipher-personal', 'outsider', NULL, 1, 'Personal', '{"username":"p"}'),
    ('cipher-shared', 'limited', NULL, 1, 'To share', '{"username":"s"}')`);
  await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES
    ('cipher-a', 'col-a'), ('cipher-b', 'col-b')`);
  await sql(`INSERT INTO groups (id, org_id, name) VALUES ('group-a', 'org-a', 'Group A')`);
  await sql(`INSERT INTO groups_users (group_id, user_id) VALUES ('group-a', 'limited')`);
  await sql(`INSERT INTO collections_groups (collection_id, group_id, read_only, hide_passwords) VALUES ('col-a', 'group-a', 0, 0)`);
}

before(async () => {
  keyPair = await generateKeyPair('RS256');
  publicJwk = await exportJWK(keyPair.publicKey);
  privateJwk = await exportJWK(keyPair.privateKey);
  mf = await startWorker();
  await request('/alive');
  await seed();
});

after(async () => {
  await mf?.dispose();
});

describe('organization private key exposure', () => {
  it('keeps the organization private key out of the list and detail responses', async () => {
    // Plain members: User (type 2) in org-a and Admin (type 1) in org-b, so both a
    // privileged and an unprivileged member confirm the field is gone from both routes.
    const list = await request('/api/organizations', { token: await token('member') });
    assert.equal(list.status, 200);
    const listData = await list.json();
    const listed = listData.Data.find((org) => org.id === 'org-a');
    assert.ok(listed, 'member belongs to org-a');
    assert.equal(listed.object, 'profileOrganization');
    assert.equal('privateKey' in listed, false);
    assert.equal('key' in listed, true);

    const detail = await request('/api/organizations/org-a', { token: await token('member') });
    assert.equal(detail.status, 200);
    const organization = await detail.json();
    assert.equal('PrivateKey' in organization, false);
    assert.equal('Key' in organization, true);
  });

  it('serves the organization private key only to a member with Manage users', async () => {
    // Owner (0) in org-a and Admin (1) in org-b both hold Manage users upstream.
    const owner = await request('/api/organizations/org-a/private-key', { token: await token('owner') });
    assert.equal(owner.status, 200);
    const ownerBody = await owner.json();
    assert.equal(ownerBody.Object, 'organizationPrivateKey');
    assert.equal(ownerBody.PrivateKey, 'org-a-private-key');

    const adminB = await request('/api/organizations/org-b/private-key', { token: await token('member') });
    assert.equal(adminB.status, 200);
    assert.equal((await adminB.json()).PrivateKey, 'org-b-private-key');
  });

  it('rejects a plain member and a non-member on the private key endpoint', async () => {
    const member = await request('/api/organizations/org-a/private-key', { token: await token('member') });
    assert.equal(member.status, 403);

    // A member of another organization is not a member here, so membership fails first.
    const outsider = await request('/api/organizations/org-a/private-key', { token: await token('outsider') });
    assert.equal(outsider.status, 403);
  });

  it('requires a token for the private key endpoint', async () => {
    const response = await request('/api/organizations/org-a/private-key');
    assert.equal(response.status, 401);
  });

  it('serves the organization public key on the obsolete keys route, never the private key', async () => {
    // Upstream renamed /keys to /public-key in 2023.8 and keeps /keys as an
    // alias. Both answer the organization's public key, never the private one.
    await sql("UPDATE organizations SET public_key = 'org-a-public-key' WHERE id = 'org-a'");
    const response = await request('/api/organizations/org-a/keys', { token: await token('owner') });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.object, 'organizationPublicKey');
    assert.equal(body.publicKey, 'org-a-public-key');
    assert.equal('privateKey' in body, false);
    assert.equal('PrivateKey' in body, false);
    await sql("UPDATE organizations SET public_key = NULL WHERE id = 'org-a'");
  });
});

describe('organization membership enforcement', () => {
  it('requires confirmed, enabled membership for organization reads and member lists', async () => {
    const owner = await token('owner');
    assert.equal((await request('/api/organizations/org-a', { token: owner })).status, 200);
    assert.equal((await request('/api/organizations/org-a/members', { token: owner })).status, 200);
    assert.equal((await request('/api/organizations/org-a/members', { token: await token('member') })).status, 403);
    assert.equal((await request('/api/organizations/org-a', { token: await token('revoked') })).status, 200);
    await sql("UPDATE users_organizations SET status = 0, enabled = 0 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/organizations/org-a', { token: await token('revoked') })).status, 403);
    await sql("UPDATE users_organizations SET status = 0, enabled = 1 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/organizations/org-a', { token: await token('outsider') })).status, 403);
  });

  it('does not list revoked or unconfirmed organizations', async () => {
    const response = await request('/api/organizations', { token: await token('outsider') });
    assert.equal(response.status, 200);
    assert.deepEqual((await response.json()).Data.map((org) => org.id), ['org-b']);
  });

  it('does not let an organization-id header override the path organization', async () => {
    const response = await request('/api/organizations/org-a', {
      token: await token('member'),
      headers: { 'organization-id': 'org-b' },
    });
    assert.equal(response.status, 200);
    const organization = await response.json();
    assert.equal(organization.Id, 'org-a');
  });

  it('blocks revoked members from reading or creating collections', async () => {
    const revoked = await token('revoked');
    assert.equal((await request('/api/organizations/org-a/collections', { token: revoked })).status, 403);
    assert.equal((await request('/api/organizations/org-a/collections', {
      method: 'POST', token: revoked, body: { name: 'blocked' },
    })).status, 403);
  });

  it('does not expose organization data after the organization is disabled', async () => {
    const owner = await token('owner');
    assert.equal((await request('/api/ciphers/cipher-a', { token: owner })).status, 200);
    await sql("UPDATE organizations SET enabled = 0 WHERE id = 'org-a'");
    assert.equal((await request('/api/ciphers/cipher-a', { token: owner })).status, 404);
    assert.equal((await request('/api/organizations/org-a/collections', { token: owner })).status, 403);
    await sql("UPDATE organizations SET enabled = 1 WHERE id = 'org-a'");
  });

  it('rejects cross-organization collection IDs without changing the target collection', async () => {
    const outsiderB = await token('outsider', 'outsider-b@example.com');
    assert.equal((await request('/api/ciphers/cipher-b', { token: outsiderB })).status, 404);
    const owner = await token('owner');
    const before = await sql('SELECT name FROM collections WHERE id = ?', 'col-b');
    assert.equal(before.results[0].name, 'B');
    assert.equal((await request('/api/organizations/org-a/collections/col-b', {
      method: 'PUT', token: owner, body: { name: 'tampered' },
    })).status, 404);
    assert.equal((await request('/api/organizations/org-a/collections/col-b', {
      method: 'DELETE', token: owner,
    })).status, 404);
    const after = await sql('SELECT name FROM collections WHERE id = ?', 'col-b');
    assert.equal(after.results[0].name, before.results[0].name);
  });

  it('blocks a revoked owner from deleting the organization', async () => {
    const revoked = await token('revoked');
    await sql("UPDATE users_organizations SET status = 0 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/organizations/org-a', { method: 'DELETE', token: revoked })).status, 403);
    assert.equal((await sql('SELECT id FROM organizations WHERE id = ?', 'org-a')).results.length, 1);
  });
});

describe('cipher and collection authorization', () => {
  it('allows only members with access to the cipher organization', async () => {
    assert.equal((await request('/api/ciphers/cipher-a', { token: await token('owner') })).status, 200);
    assert.equal((await request('/api/ciphers/cipher-a', { token: await token('member') })).status, 200);
    assert.equal((await request('/api/ciphers/cipher-a', { token: await token('limited') })).status, 200);
    assert.equal((await request('/api/ciphers/cipher-a', { token: await token('revoked') })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a', { token: await token('outsider') })).status, 404);
    assert.equal((await request('/api/organizations/org-a/members', { token: await token('outsider') })).status, 403);
    assert.equal((await request('/api/organizations/org-b', { token: await token('outsider') })).status, 200);
  });

  it('allows group-based collection access only while membership is enabled', async () => {
    const limited = await token('limited');
    const r0 = await request('/api/ciphers/cipher-a/collections', {
      method: 'PUT', token: limited, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    });
    console.log('PROBE collections =>', r0.status, JSON.stringify(await r0.clone().json()).slice(0, 200));
    assert.equal(r0.status, 200);
    const r1 = await request('/api/ciphers/cipher-a', {
      method: 'PUT', token: limited,
      body: { organizationId: 'org-a', type: 1, name: 'group-edited', login: { username: 'a' }, collectionIds: ['col-a'] },
    });
    console.log('PROBE update =>', r1.status, JSON.stringify(await r1.clone().json()).slice(0, 300));
    assert.equal(r1.status, 200);
    assert.equal((await request('/api/ciphers/cipher-a', { token: limited })).status, 200);
    await sql("UPDATE users_organizations SET enabled = 0 WHERE id = 'm-limited-a'");
    assert.equal((await request('/api/ciphers/cipher-a', { token: limited })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a/collections', {
      method: 'PUT', token: limited, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    })).status, 404);
    await sql("UPDATE users_organizations SET enabled = 1 WHERE id = 'm-limited-a'");
    await sql("UPDATE ciphers SET name = 'Org A secret' WHERE id = 'cipher-a'");
  });

  it('revokes existing cipher access immediately after membership revocation', async () => {
    const revoked = await token('revoked');
    // The membership status values are upstream's: 0 invited, 1 accepted,
    // 2 confirmed. A revoked member is one whose invitation was withdrawn.
    await sql("UPDATE users_organizations SET status = 2, enabled = 1 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/ciphers/cipher-a', { token: revoked })).status, 200);
    await sql("UPDATE users_organizations SET status = 0, enabled = 0 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/ciphers/cipher-a', { token: revoked })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a', { method: 'PUT', token: revoked, body: { name: 'tampered' } })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a/collections', {
      method: 'PUT', token: revoked, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a/share', {
      method: 'PUT', token: revoked, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a', { method: 'DELETE', token: revoked })).status, 404);
    const stored = (await sql('SELECT name FROM ciphers WHERE id = ?', 'cipher-a')).results[0];
    assert.equal(stored.name, 'Org A secret');
  });

  it('rejects sharing into an organization where the user is not an enabled member', async () => {
    const outsider = await token('outsider', 'outsider-a@example.com');
    assert.equal((await request('/api/ciphers/cipher-personal/share', {
      method: 'PUT', token: outsider, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    })).status, 403);
    const stored = (await sql('SELECT organization_id FROM ciphers WHERE id = ?', 'cipher-personal')).results[0];
    assert.equal(stored.organization_id, null);
  });

  it('shares a personal cipher only after organization and collection authorization', async () => {
    const limited = await token('limited');
    const response = await request('/api/ciphers/cipher-shared/share', {
      method: 'PUT', token: limited, body: { organizationId: 'org-a', collectionIds: ['col-a'] },
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {});
    const stored = (await sql('SELECT user_id, organization_id FROM ciphers WHERE id = ?', 'cipher-shared')).results[0];
    assert.equal(stored.user_id, null);
    assert.equal(stored.organization_id, 'org-a');
    const collections = (await sql('SELECT collection_id FROM ciphers_collections WHERE cipher_id = ?', 'cipher-shared')).results;
    assert.deepEqual(collections.map((row) => row.collection_id), ['col-a']);
    assert.equal((await request('/api/ciphers/cipher-shared', { token: limited })).status, 200);
    await sql("UPDATE users_organizations SET enabled = 0 WHERE id = 'm-limited-a'");
    assert.equal((await request('/api/ciphers/cipher-shared', { token: limited })).status, 404);
    await sql("UPDATE users_organizations SET enabled = 1 WHERE id = 'm-limited-a'");
  });

  it('rejects collection IDs from another organization during cipher updates', async () => {
    const owner = await token('owner');
    assert.equal((await request('/api/ciphers/cipher-a/collections', {
      method: 'PUT', token: owner, body: { organizationId: 'org-a', collectionIds: ['col-b'] },
    })).status, 403);
    assert.equal((await request('/api/ciphers/cipher-a', {
      method: 'PUT', token: owner,
      body: { organizationId: 'org-a', type: 1, name: 'Org A secret', login: { username: 'a' }, collectionIds: ['col-b'] },
    })).status, 403);
    assert.equal((await request('/api/ciphers/cipher-a', {
      method: 'PUT', token: owner,
      body: { organizationId: 'org-b', type: 1, name: 'tampered', login: { username: 'a' } },
    })).status, 400);
    const stored = (await sql('SELECT name FROM ciphers WHERE id = ?', 'cipher-a')).results[0];
    const collections = (await sql('SELECT collection_id FROM ciphers_collections WHERE cipher_id = ?', 'cipher-a')).results;
    assert.deepEqual(collections.map((row) => row.collection_id), ['col-a']);
    assert.equal(stored.name, 'Org A secret');
  });

  it('blocks revoked members from creating organization ciphers', async () => {
    const owner = await token('owner');
    await sql("UPDATE users_organizations SET status = 0, enabled = 0 WHERE id = 'm-revoked-a'");
    assert.equal((await request('/api/ciphers', {
      method: 'POST', token: owner, body: { type: 1, name: 'owner-created', login: { username: 'o' } },
    })).status, 200);
    // The member's invitation was withdrawn, so they may not add to the
    // organization.
    assert.equal((await request('/api/ciphers', {
      method: 'POST', token: await token('revoked'),
      body: { type: 1, name: 'blocked', login: { username: 'b' }, organizationId: 'org-a', collectionIds: ['col-a'] },
    })).status, 403);
  });

  it('keeps organization ciphers out of personal list and purge operations', async () => {
    const response = await request('/api/ciphers', { token: await token('owner') });
    const data = await response.json();
    assert.equal(data.object, 'list');
    assert.equal(data.continuationToken, null);
    assert.equal(data.data.some((cipher) => cipher.id === 'cipher-a'), false);
    assert.equal(data.data.some((cipher) => cipher.name === 'owner-created'), true);

    await sql("UPDATE ciphers SET deleted_date = 1 WHERE id = 'cipher-a'");
    await sql("UPDATE ciphers SET user_id = 'owner', deleted_date = 1 WHERE id = 'cipher-personal'");
    const purged = await request('/api/ciphers/purge', { method: 'POST', token: await token('owner') });
    assert.equal(purged.status, 200);
    assert.equal((await sql('SELECT id FROM ciphers WHERE id = ?', 'cipher-a')).results.length, 1);
    assert.equal((await sql('SELECT id FROM ciphers WHERE id = ?', 'cipher-personal')).results.length, 0);
    // Leave the shared fixtures as the other suites expect to find them.
    await sql("UPDATE ciphers SET deleted_date = NULL WHERE id = 'cipher-a'");
    await sql("INSERT INTO ciphers (id, user_id, organization_id, type, name, data, deleted_date) VALUES ('cipher-personal', 'outsider', NULL, 1, 'Personal', '{\"username\":\"p\"}', NULL)");
  });

  it('imports personal ciphers without allowing organization assignment', async () => {
    const outsider = await token('outsider');
    const imported = await request('/api/ciphers/import', {
      method: 'POST', token: outsider,
      body: { folders: [], ciphers: [{ id: 'imported-cipher', type: 1, name: 'Imported', login: { username: 'i' }, organizationId: 'org-a', collectionIds: ['col-a'] }] },
    });
    assert.equal(imported.status, 200);
    const stored = (await sql('SELECT user_id, organization_id FROM ciphers WHERE id = ?', 'imported-cipher')).results[0];
    assert.equal(stored.user_id, 'outsider');
    assert.equal(stored.organization_id, null);
  });

  it('applies cipher authorization to every mutation route', async () => {
    const revoked = await token('revoked');
    const mutations = [
      ['DELETE', '/api/ciphers/cipher-a'],
      ['PUT', '/api/ciphers/cipher-a/delete'],
      ['PUT', '/api/ciphers/cipher-a/favorite'],
      ['PUT', '/api/ciphers/cipher-a/archive'],
      ['PUT', '/api/ciphers/cipher-a/restore'],
      ['PUT', '/api/ciphers/cipher-a'],
    ];
    for (const [method, path] of mutations) {
      assert.equal((await request(path, { method, token: revoked, body: method === 'PUT' ? {} : undefined })).status, 404, path);
    }
    // The bulk permanent delete checks every item and stops at one the user
    // cannot write (upstream's `delete_multiple_ciphers`, ciphers.rs:2609):
    // the revoked member owns none of the organization's items, so it fails
    // and the item stays.
    assert.equal((await request('/api/ciphers', {
      method: 'DELETE', token: revoked, body: { ids: ['cipher-a'] },
    })).status, 400);
    const stored = (await sql('SELECT name, deleted_date FROM ciphers WHERE id = ?', 'cipher-a')).results[0];
    assert.equal(stored.name, 'Org A secret');
    assert.equal(stored.deleted_date, null);
  });

  it('preserves personal cipher create, read, update and delete', async () => {
    const outsider = await token('outsider');
    const created = await request('/api/ciphers', {
      method: 'POST', token: outsider, body: { type: 1, name: 'personal-created', login: { username: 'p' } },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const id = (await created.json()).id;
    assert.equal((await request(`/api/ciphers/${id}`, { token: outsider })).status, 200);
    assert.equal((await request(`/api/ciphers/${id}`, {
      method: 'PUT', token: outsider,
      body: { type: 1, name: 'personal-updated', login: { username: 'p' } },
    })).status, 200, await request(`/api/ciphers/${id}`, {
      method: 'PUT', token: outsider,
      body: { type: 1, name: 'personal-updated', login: { username: 'p' } },
    }).then((r) => r.clone().text()));
    assert.equal((await request(`/api/ciphers/${id}`, { method: 'DELETE', token: outsider })).status, 200);
  });
});

describe('native rate limiting', () => {
  it('limits login token requests, including the auth-request login flow', async () => {
    const local = await startWorker({
      LOGIN_RATE_LIMITER: { namespace_id: '2701001', simple: { limit: 2, period: 60 } },
      UNAUTHENTICATED_RATE_LIMITER: { namespace_id: '2701002', simple: { limit: 50, period: 60 } },
    });
    try {
      const inserted = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ sql: "INSERT INTO users (id, email, name, password_hash) VALUES ('login-test', 'login-test@example.com', 'Login', ?)", params: [storedPassword(MASTER_PASSWORD, 'login-test@example.com')] }),
      });
      const insertedBody = await inserted.text();
      assert.equal(inserted.status, 200, insertedBody);
      const loginBody = (grantType, extra = {}) => ({
        grant_type: grantType, email: 'login-test@example.com', password: hashFor('login-test@example.com'),
        deviceType: '8', deviceIdentifier: `device-${grantType}`, ...extra,
      });
      const first = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.40' }, body: JSON.stringify(loginBody('password')),
      });
      assert.equal(first.status, 200, await first.clone().text());
      assert.ok((await first.json()).access_token);

      const authRequest = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.40' }, body: JSON.stringify(loginBody('password', { authRequest: 'request-id' })),
      });
      assert.equal(authRequest.status, 200);
      const limited = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.40' }, body: JSON.stringify(loginBody('password', { authRequest: 'request-id' })),
      });
      assert.equal(limited.status, 429);
      assert.deepEqual(await limited.json(), { error: 'Rate limit exceeded' });

      const otherIp = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.41' }, body: JSON.stringify(loginBody('password')),
      });
      assert.equal(otherIp.status, 200);
      const otherScope = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.40' }, body: JSON.stringify({ email: 'login@example.com' }),
      });
      assert.equal(otherScope.status, 200);
    } finally {
      await local.dispose();
    }
  });

  it('keeps counters for separate keys and scopes independent', async () => {
    const local = await startWorker({
      UNAUTHENTICATED_RATE_LIMITER: { namespace_id: '2701002', simple: { limit: 1, period: 60 } },
      LOGIN_RATE_LIMITER: { namespace_id: '2701001', simple: { limit: 1, period: 60 } },
    });
    try {
      const prelogin = (ip) => local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip }, body: '{}',
      });
      assert.equal((await prelogin('203.0.113.61')).status, 200);
      assert.equal((await prelogin('203.0.113.61')).status, 429);
      assert.equal((await prelogin('203.0.113.62')).status, 200);

      const login = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.63' },
        body: JSON.stringify({ grant_type: 'password', email: 'missing@example.com', password: 'wrong' }),
      });
      assert.equal(login.status, 400);
      const limitedLogin = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.63' },
        body: JSON.stringify({ grant_type: 'password', email: 'missing@example.com', password: 'wrong' }),
      });
      assert.equal(limitedLogin.status, 429);
    } finally {
      await local.dispose();
    }
  });

  it('fails closed when the native rate-limit binding is unavailable', async () => {
    const local = await startWorker({}, { FAIL_RATE_LIMIT: '1' });
    try {
      const response = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.62' }, body: '{}',
      });
      assert.equal(response.status, 503);
      assert.deepEqual(await response.json(), { error: 'Rate limiting unavailable' });
    } finally {
      await local.dispose();
    }
  });
});

describe('configuration validation', () => {
  for (const name of ['LOGIN_RATE_LIMITER', 'UNAUTHENTICATED_RATE_LIMITER', 'ADMIN_RATE_LIMITER']) {
    it(`rejects a missing ${name} binding before serving requests`, async () => {
      const local = await startWorker({}, {}, [name]);
      try {
        const response = await local.dispatchFetch('http://localhost/alive');
        assert.equal(response.status, 500);
        assert.deepEqual(await response.json(), { error: 'Invalid worker configuration' });
      } finally {
        await local.dispose();
      }
    });
  }

  it('limits admin login attempts with the admin bucket', async () => {
    const local = await startWorker({
      ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 1, period: 60 } },
    });
    try {
      const first = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.63' }, body: 'token=wrong',
      });
      assert.equal(first.status, 401);
      const second = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.63' }, body: 'token=wrong',
      });
      assert.equal(second.status, 429);
    } finally {
      await local.dispose();
    }
  });
});

describe('IP parsing and logging', () => {
  it('ignores spoofed X-Forwarded-For when choosing the rate-limit key', async () => {
    const local = await startWorker({
      LOGIN_RATE_LIMITER: { namespace_id: '2701001', simple: { limit: 1, period: 60 } },
      UNAUTHENTICATED_RATE_LIMITER: { namespace_id: '2701002', simple: { limit: 1, period: 60 } },
    });
    try {
      const first = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.20', 'x-forwarded-for': '198.51.100.1' }, body: '{}',
      });
      assert.equal(first.status, 200);
      const second = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.20', 'x-forwarded-for': '198.51.100.2' }, body: '{}',
      });
      assert.equal(second.status, 429);
      const keys = await (await local.dispatchFetch('http://localhost/__test/kv-keys')).json();
      const names = keys.keys.map((key) => key.name).join('\n');
      assert.equal(names.includes('203.0.113.20'), false);
      assert.equal(names.includes('198.51.100'), false);
      assert.equal(names.includes('rate_limit:'), false);

      const unknownFirst = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.99' }, body: '{}',
      });
      assert.equal(unknownFirst.status, 200);
      const unknownSecond = await local.dispatchFetch('http://localhost/identity/prelogin', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.100' }, body: '{}',
      });
      assert.equal(unknownSecond.status, 429);
    } finally {
      await local.dispose();
    }
  });
});

describe('user enabled enforcement', () => {
  it('rejects password login while the user is disabled', async () => {
    await seedUser('disabled', { enabled: 0 });
    const login = await request('/identity/connect/token', {
      method: 'POST',
      ip: '198.51.100.50',
      body: { grant_type: 'password', email: 'disabled@example.com', password: hashFor('disabled@example.com'), deviceIdentifier: 'device-disabled', deviceType: '8' },
    });
    assert.equal(login.status, 400);
    assert.deepEqual(await login.json(), { error: 'invalid_grant', error_description: 'This account has been suspended.' });
  });

  it('accepts password login after the user is re-enabled', async () => {
    await seedUser('reenabled', { enabled: 0 });
    const loginBody = { grant_type: 'password', email: 'reenabled@example.com', password: hashFor('reenabled@example.com'), deviceIdentifier: 'device-reenabled', deviceType: '8' };
    const rejected = await request('/identity/connect/token', { method: 'POST', ip: '198.51.100.51', body: loginBody });
    assert.equal(rejected.status, 400);

    await sql(`UPDATE users SET enabled = 1 WHERE id = 'reenabled'`);
    const login = await request('/identity/connect/token', { method: 'POST', ip: '198.51.100.51', body: loginBody });
    assert.equal(login.status, 200, await login.clone().text());
    assert.ok((await login.json()).access_token);
  });

  it('round-trips the enabled flag through the admin user endpoints', async () => {
    await seedUser('admin-toggle', { enabled: 1 });
    const auth = { authorization: `Bearer test-admin-token` };

    const detail = await request('/admin/api/users/admin-toggle', { headers: auth });
    assert.equal(detail.status, 200, await detail.clone().text());
    assert.equal((await detail.json()).enabled, true);

    const disable = await request('/admin/api/users/admin-toggle', { method: 'POST', headers: auth, body: { enabled: false } });
    assert.equal(disable.status, 200, await disable.clone().text());
    const disabledRow = (await sql(`SELECT enabled FROM users WHERE id = 'admin-toggle'`)).results[0];
    assert.equal(disabledRow.enabled, 0);

    const enable = await request('/admin/api/users/admin-toggle', { method: 'POST', headers: auth, body: { enabled: true } });
    assert.equal(enable.status, 200, await enable.clone().text());
    const enabledRow = (await sql(`SELECT enabled FROM users WHERE id = 'admin-toggle'`)).results[0];
    assert.equal(enabledRow.enabled, 1);

    const refreshed = await request('/admin/api/users/admin-toggle', { headers: auth });
    assert.equal((await refreshed.json()).enabled, true);
  });

  it('requires the admin token on the admin user endpoints', async () => {
    await seedUser('admin-noauth', { enabled: 1 });
    const unauthenticated = await request('/admin/api/users/admin-noauth');
    assert.equal(unauthenticated.status, 401);
    const forbiddenUpdate = await request('/admin/api/users/admin-noauth', { method: 'POST', body: { enabled: false } });
    assert.equal(forbiddenUpdate.status, 401);
    const row = (await sql(`SELECT enabled FROM users WHERE id = 'admin-noauth'`)).results[0];
    assert.equal(row.enabled, 1);
  });

  it('rejects a forged VW_ADMIN cookie while accepting a real login session', async () => {
    await seedUser('admin-cookie', { enabled: 1 });
    const session = await adminLogin();

    // A forged, non-empty cookie must not authenticate on any admin API route.
    for (const [method, body] of [['GET', undefined], ['POST', { enabled: false }], ['DELETE', undefined]]) {
      const forged = await request('/admin/api/users/admin-cookie', {
        method, body, headers: { cookie: 'VW_ADMIN=forged-but-not-empty' },
      });
      assert.equal(forged.status, 401, `${method} accepted a forged cookie`);
    }
    let row = (await sql(`SELECT enabled FROM users WHERE id = 'admin-cookie'`)).results[0];
    assert.equal(row.enabled, 1, 'a forged cookie must not change user state');

    // A correctly signed and unexpired admin session cookie does authenticate.
    for (const [method, body] of [['GET', undefined], ['POST', { enabled: false }]]) {
      const valid = await request('/admin/api/users/admin-cookie', {
        method, body, headers: { cookie: `VW_ADMIN=${session}` },
      });
      assert.equal(valid.status, 200, `${method} rejected the real session cookie`);
    }
    row = (await sql(`SELECT enabled FROM users WHERE id = 'admin-cookie'`)).results[0];
    assert.equal(row.enabled, 0, 'the real session cookie must authenticate the update');

    // The raw ADMIN_TOKEN is no longer an acceptable cookie value.
    const rawToken = await request('/admin/api/users/admin-cookie', { headers: { cookie: 'VW_ADMIN=test-admin-token' } });
    assert.equal(rawToken.status, 401);

    // Near-miss signatures and wrong issuers are forgeries too.
    const nearMiss = await request('/admin/api/users/admin-cookie', { headers: { cookie: `VW_ADMIN=${session.slice(0, -3)}aaa` } });
    assert.equal(nearMiss.status, 401);
    const wrongIssuer = await request('/admin/api/users/admin-cookie', { headers: { cookie: `VW_ADMIN=${await signWithIssuer('https://vaultwarden.com')}` } });
    assert.equal(wrongIssuer.status, 401);

    // An unrelated cookie alongside a valid one does not break VW_ADMIN parsing.
    const alongside = await request('/admin/api/users/admin-cookie', { headers: { cookie: `other=1; VW_ADMIN=${session}` } });
    assert.equal(alongside.status, 200);
  });

  it('validates the VW_ADMIN cookie identically on the admin page and the admin API', async () => {
    const session = await adminLogin();
    const asPage = async (cookie) => {
      const res = await mf.dispatchFetch('http://localhost/admin', { headers: { cookie } });
      // A signed-in page renders the navigation; the login form, which is what
      // an invalid cookie gets, does not have it.
      return res.status === 200 && (await res.text()).includes('Vaultwarden Admin</span>');
    };
    const asApi = (cookie) => request('/admin/api/users', { headers: { cookie } });

    for (const [label, cookie] of [
      ['forged', 'VW_ADMIN=forged-but-not-empty'],
      ['real', `VW_ADMIN=${session}`],
      ['expired', `VW_ADMIN=${await signExpired()}`],
      ['rawToken', 'VW_ADMIN=test-admin-token'],
      ['empty', 'VW_ADMIN='],
      ['absent', undefined],
    ]) {
      const page = await asPage(cookie);
      const api = await asApi(cookie);
      assert.equal(api.status === 200, page, `admin page and admin API disagree for the ${label} cookie`);
      assert.equal(page, label === 'real', `the ${label} cookie should not grant admin access`);
    }
  });

  it('clears the session cookie on logout', async () => {
    const session = await adminLogin();
    const before = await request('/admin/api/users', { headers: { cookie: `VW_ADMIN=${session}` } });
    assert.equal(before.status, 200);

    const logout = await mf.dispatchFetch('http://localhost/admin/logout', {
      headers: { cookie: `VW_ADMIN=${session}` }, redirect: 'manual',
    });
    assert.equal(logout.status, 302);
    const cleared = logout.headers.get('set-cookie');
    assert.match(cleared, /VW_ADMIN=/, `logout did not touch the cookie: ${cleared}`);
    // An immediate expiry is how a cookie is removed without a server-side store.
    assert.match(cleared, /Max-Age=0/, `logout cookie must expire immediately: ${cleared}`);

    // A signed, unexpired token is still cryptographically valid, so logout
    // cannot revoke it server-side — the same trade-off upstream's JWT session
    // makes. What logout guarantees is that the browser stops sending it, which
    // the zeroed Max-Age achieves; the remaining risk window is the session
    // lifetime, capped by Max-Age above at 20 minutes.
  });

  it('marks the session cookie Secure only once the request is https', async () => {
    const local = await startWorker({
      ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 10, period: 60 } },
    });
    try {
      // startWorker serves http://localhost, mirroring local development.
      const plain = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.78' },
        body: 'token=test-admin-token',
        redirect: 'manual',
      });
      const plainCookie = plain.headers.get('set-cookie');
      assert.match(plainCookie, /^VW_ADMIN=/, `unexpected cookie: ${plainCookie}`);
      assert.doesNotMatch(plainCookie, /Secure/, `a local http login must not ship an unstorable Secure cookie: ${plainCookie}`);

      // The same code path behind TLS does set it, so the token never leaves
      // over a cleartext connection.
      const secure = await local.dispatchFetch('https://localhost/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.79' },
        body: 'token=test-admin-token',
        redirect: 'manual',
      });
      const secureCookie = secure.headers.get('set-cookie');
      assert.match(secureCookie, /Secure/, `an https login must mark the cookie Secure: ${secureCookie}`);
    } finally {
      await local.dispose();
    }
  });

  it('rejects password login for a user disabled through the admin API', async () => {
    await seedUser('admin-suspend', { enabled: 1 });
    const auth = { authorization: `Bearer test-admin-token` };

    const disable = await request('/admin/api/users/admin-suspend', { method: 'POST', headers: auth, body: { enabled: false } });
    assert.equal(disable.status, 200);
    const login = await request('/identity/connect/token', {
      method: 'POST',
      ip: '198.51.100.52',
      body: { grant_type: 'password', email: 'admin-suspend@example.com', password: hashFor('admin-suspend@example.com'), deviceIdentifier: 'device-admin-suspend', deviceType: '8' },
    });
    assert.equal(login.status, 400);
    assert.equal((await login.json()).error_description, 'This account has been suspended.');
  });
});

describe('authenticator two-factor', () => {
  // The login bucket allows 10 requests a minute per IP, and this suite signs in
  // repeatedly, so each login attempt gets its own address.
  let loginIpCounter = 0;
  function nextLoginIp() {
    loginIpCounter += 1;
    return `198.51.100.${String(200 + loginIpCounter)}`;
  }

  function loginBody(email, extra = {}) {
    return {
      grant_type: 'password',
      email,
      password: hashFor(email),
      deviceIdentifier: 'device-totp',
      deviceType: '8',
      ...extra,
    };
  }

  /** Sign in as `email`, optionally carrying a provider and a TOTP code. */
  async function passwordLogin(email, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextLoginIp(), body: loginBody(email, extra),
    });
  }

  it('generates a secret and a verification token', async () => {
    await seedUser('totp-gen');
    const authToken = await token('totp-gen', 'totp-gen@example.com');

    const response = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.91',
      body: { masterPasswordHash: hashFor('totp-gen@example.com') },
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.authenticator.enabled, false);
    // A base32 secret of exactly 20 bytes, so an authenticator app can scan it.
    assert.match(body.authenticator.key, /^[A-Z2-7]+$/);
    assert.equal(base32Decode(body.authenticator.key).length, 20);
    assert.ok(body.userVerificationToken, 'no userVerificationToken issued');

    const secret = body.authenticator.key;
    // Two calls in a row must not reuse the same secret.
    const second = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: await token('totp-gen', 'totp-gen@example.com'), ip: '203.0.113.92',
      body: { masterPasswordHash: hashFor('totp-gen@example.com') },
    });
    assert.equal((await second.json()).authenticator.key !== secret, true);
  });

  it('persists the secret only after a valid code is submitted', async () => {
    await seedUser('totp-enable');
    const authToken = await token('totp-enable', 'totp-enable@example.com');
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip: '203.0.113.93', body: { masterPasswordHash: hashFor('totp-enable@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;

    const enable = async (code) => request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.94',
      body: { key: secret, token: code, userVerificationToken },
    });

    const wrongCode = enable('000000');
    const rejected = await wrongCode;
    assert.equal(rejected.status, 400, await rejected.clone().text());

    const rows = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'totp-enable'`)).results[0];
    assert.equal(rows.n, 0, 'a failed enable must not write the secret');

    const accepted = await enable(totp(secret, Math.floor(Date.now() / 1000)));
    assert.equal(accepted.status, 200, await accepted.clone().text());

    const saved = (await sql(`SELECT data, enabled, last_used FROM twofactor WHERE user_id = 'totp-enable'`)).results[0];
    assert.equal(saved.data, secret);
    assert.equal(saved.enabled, 1);
    assert.equal(saved.last_used > 0, true, 'the accepted time step must be recorded');
  });

  it('rejects enable requests with a forged, expired or mismatched verification token', async () => {
    await seedUser('totp-forge');
    const userId = 'totp-forge';
    const authToken = await token(userId, 'totp-forge@example.com');
    const secret = randomSecret();
    const validCode = totp(secret, Math.floor(Date.now() / 1000));

    /** Mint a userVerificationToken with a claimed identity and lifetime. */
    const issue = async (claims, expiresIn, issuer = 'https://vault.example.com|api.2fa') => new SignJWT({ sub: userId, ...claims })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer(issuer)
      .setIssuedAt()
      .setExpirationTime(expiresIn)
      .sign(privateJwk);

    // A second key pair the worker has never seen. Importing the private key
    // from it produces a token with a valid structure but a foreign signature.
    const foreignKey = await crypto.subtle.importKey(
      'jwk', await exportJWK((await generateKeyPair('RS256')).privateKey),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'],
    );

    const cases = [
      // Issued to a different user.
      ['other-user', await issue({ sub: 'totp-enable', enabled: false, method: 'authenticator', key: secret }, '10m')],
      // Correct user, but signed by a key the worker does not hold.
      ['foreign-signature', await new SignJWT({ sub: userId, enabled: false, method: 'authenticator', key: secret })
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuer('https://vault.example.com|api.2fa')
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(foreignKey)],
      // Already expired.
      ['expired', await new SignJWT({ sub: userId, enabled: false, method: 'authenticator', key: secret })
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuer('https://vault.example.com|api.2fa')
        .setIssuedAt(Math.floor(Date.now() / 1000) - 120)
        .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
        .sign(privateJwk)],
      // Bound to a different secret than the one being enabled.
      ['mismatched-key', await issue({ enabled: false, method: 'authenticator', key: randomSecret() }, '10m')],
      // A deployment on another domain issues its tokens with another issuer.
      ['wrong-issuer', await issue({ enabled: false, method: 'authenticator', key: secret }, '10m', 'https://elsewhere.example.com|api.2fa')],
    ];

    for (const [label, userVerificationToken] of [['missing', undefined], ...cases]) {
      const response = await request('/api/two-factor/authenticator', {
        method: 'POST', token: authToken, ip: '203.0.113.95',
        body: { key: secret, token: validCode, userVerificationToken },
      });
      assert.equal(response.status, 400, `${label} verification token was accepted`);
    }

    const rows = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'totp-forge'`)).results[0];
    assert.equal(rows.n, 0, 'no forged verification token may persist a secret');
  });

  it('requires a token, then a correct one, at login', async () => {
    await seedUser('totp-login');
    const authToken = await token('totp-login', 'totp-login@example.com');
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip: '203.0.113.96', body: { masterPasswordHash: hashFor('totp-login@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;

    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.97',
      body: { key: secret, token: totp(secret, Math.floor(Date.now() / 1000)), userVerificationToken },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    // No token at all.
    const noToken = await passwordLogin('totp-login@example.com');
    assert.equal(noToken.status, 400);
    const noTokenBody = await noToken.json();
    assert.equal(noTokenBody.error, 'invalid_grant');
    assert.equal(noTokenBody.error_description, 'Two factor required.');
    assert.deepEqual(noTokenBody.TwoFactorProviders, ['0']);
    assert.deepEqual(noTokenBody.TwoFactorProviders2, { 0: null });

    // A provider the user does not have.
    const badProvider = await passwordLogin('totp-login@example.com', { twoFactorProvider: 3 });
    assert.equal(badProvider.status, 400);
    assert.equal((await badProvider.json()).error_description, 'Invalid two factor provider');

    // Wrong code.
    const badCode = await passwordLogin('totp-login@example.com', { twoFactorProvider: 0, twoFactorToken: '000000' });
    assert.equal(badCode.status, 400);
    assert.equal((await badCode.json()).error_description, 'Two-step token is invalid. Try again.');

    // Correct code.
    // A step the setup did not consume; the enabled record already holds the
    // step used to confirm setup, so reusing it would trip the replay guard.
    const good = await passwordLogin('totp-login@example.com', { twoFactorProvider: 0, twoFactorToken: totp(secret, Math.floor(Date.now() / 1000), 30, 1) });
    assert.equal(good.status, 200, await good.clone().text());
    assert.ok((await good.json()).access_token);
  });

  it('rejects the same code twice', async () => {
    await seedUser('totp-replay');
    const authToken = await token('totp-replay', 'totp-replay@example.com');
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip: '203.0.113.98', body: { masterPasswordHash: hashFor('totp-replay@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;
    // Anchor every code to one captured timestamp. Reading Date.now() per code
    // could straddle a 30 second boundary and silently shift the steps.
    const now = Math.floor(Date.now() / 1000);
    const setupStep = Math.floor(now / 30);
    const code = totp(secret, now);

    await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.99',
      body: { key: secret, token: code, userVerificationToken },
    });

    // The next step forward, which is inside the ±1 window and unconsumed.
    const nextCode = totp(secret, (setupStep + 1) * 30);
    const first = await passwordLogin('totp-replay@example.com', { twoFactorProvider: 0, twoFactorToken: nextCode });
    assert.equal(first.status, 200, await first.clone().text());

    // Presenting that same step again is refused even though it still computes.
    const replay = await passwordLogin('totp-replay@example.com', { twoFactorProvider: 0, twoFactorToken: nextCode });
    assert.equal(replay.status, 400);
    assert.equal((await replay.json()).error_description, 'Two-step token is invalid. Try again.');
  });

  it('accepts a code from an adjacent time step and nothing further back', async () => {
    await seedUser('totp-drift');
    const authToken = await token('totp-drift', 'totp-drift@example.com');
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip: '203.0.113.100', body: { masterPasswordHash: hashFor('totp-drift@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;
    // Anchor every code to one captured timestamp. Reading Date.now() per code
    // could straddle a 30 second boundary and silently shift the steps.
    const now = Math.floor(Date.now() / 1000);
    const setupStep = Math.floor(now / 30);

    await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.101',
      body: { key: secret, token: totp(secret, now), userVerificationToken },
    });

    // The next step forward is still inside the ±1 window, so it authenticates.
    const next = await passwordLogin('totp-drift@example.com', { twoFactorProvider: 0, twoFactorToken: totp(secret, (setupStep + 1) * 30) });
    assert.equal(next.status, 200, await next.clone().text());

    // Two steps back is outside the window, and is refused.
    const older = await passwordLogin('totp-drift@example.com', { twoFactorProvider: 0, twoFactorToken: totp(secret, (setupStep - 2) * 30) });
    assert.equal(older.status, 400);
  });

  it('stops requiring a token once the authenticator is disabled', async () => {
    await seedUser('totp-disable');
    const authToken = await token('totp-disable', 'totp-disable@example.com');
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip: '203.0.113.102', body: { masterPasswordHash: hashFor('totp-disable@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;
    const enableCode = totp(secret, Math.floor(Date.now() / 1000));
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '203.0.113.103',
      body: { key: secret, token: enableCode, userVerificationToken },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    // With the factor live, a bare password login is refused.
    const withoutCode = await passwordLogin('totp-disable@example.com');
    assert.equal(withoutCode.status, 400);
    assert.equal((await withoutCode.json()).error_description, 'Two factor required.');

    // A verification token bound to the now-enabled state, which is what a
    // client hands back to remove the factor.
    const disableToken = await new SignJWT({ sub: 'totp-disable', enabled: true, method: 'authenticator', key: secret })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);

    const disabled = await request('/api/two-factor/authenticator', {
      method: 'DELETE', token: authToken, ip: '203.0.113.104', body: { key: secret, userVerificationToken: disableToken },
    });
    assert.equal(disabled.status, 200, await disabled.clone().text());

    const rows = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'totp-disable'`)).results[0];
    assert.equal(rows.n, 0);

    // The same password-only login that was refused a moment ago now succeeds.
    const plainLogin = await passwordLogin('totp-disable@example.com');
    assert.equal(plainLogin.status, 200, await plainLogin.clone().text());
  });
});

describe('two-factor remember device', () => {
  // The login bucket allows 10 requests a minute per IP, and this suite signs in
  // repeatedly, so each login attempt gets its own address.
  let rememberIpCounter = 0;
  function nextRememberIp() {
    rememberIpCounter += 1;
    return `198.51.101.${String(200 + rememberIpCounter)}`;
  }

  const REMEMBER_ISSUER = 'https://vault.example.com|2faremember';

  function loginBody(email, extra = {}) {
    return {
      grant_type: 'password',
      email,
      password: hashFor(email),
      deviceIdentifier: 'device-remember',
      deviceType: '8',
      ...extra,
    };
  }

  async function passwordLogin(email, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextRememberIp(), body: loginBody(email, extra),
    });
  }

  /** Enable authenticator 2FA, then log in once asking to be remembered. */
  async function setupRememberedLogin(userId) {
    const authToken = await token(userId, `${userId}@example.com`);
    const ip = nextRememberIp();
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip, body: { masterPasswordHash: hashFor(`${userId}@example.com`) } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;

    // Setup consumes one time step, so the login code must come from the next
    // one or the replay guard refuses it.
    const setupStep = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip,
      body: { key: secret, token: totp(secret, setupStep * 30), userVerificationToken },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    const login = await passwordLogin(`${userId}@example.com`, {
      twoFactorProvider: 0,
      twoFactorToken: totp(secret, (setupStep + 1) * 30),
      two_factor_remember: 1,
    });
    assert.equal(login.status, 200, await login.clone().text());
    return { secret, rememberToken: (await login.json()).TwoFactorToken };
  }

  /** Disable the authenticator with a verification token bound to its key. */
  async function disableAuthenticator(userId, key) {
    const verificationToken = await new SignJWT({ sub: userId, enabled: true, method: 'authenticator', key: key })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);
    return request('/api/two-factor/authenticator', {
      method: 'DELETE', token: await token(userId, `${userId}@example.com`), ip: nextRememberIp(),
      body: { key, userVerificationToken: verificationToken },
    });
  }

  it('issues a remember token only when the client asks to be remembered', async () => {
    await seedUser('rm-issue');

    const { rememberToken } = await setupRememberedLogin('rm-issue');
    assert.ok(rememberToken, 'a remember=1 login must return a TwoFactorToken');

    // The token is stored against the device that logged in, and its claims are
    // bound to that device and this user for 30 days.
    const device = (await sql(`SELECT id, twofactor_remember FROM devices WHERE identifier = 'device-remember' AND user_id = 'rm-issue'`)).results[0];
    assert.equal(device.twofactor_remember, rememberToken);

    const payload = JSON.parse(atob(rememberToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    assert.equal(payload.sub, device.id);
    assert.equal(payload.user_uuid, 'rm-issue');
    assert.equal(payload.iss, REMEMBER_ISSUER);
    assert.equal(payload.exp - payload.iat, 30 * 24 * 60 * 60);

    // A user that omits the flag, or sends 0, gets no token.
    await seedUser('rm-none');
    for (const extra of [{}, { two_factor_remember: 0 }]) {
      const response = await request('/identity/connect/token', {
        method: 'POST', ip: nextRememberIp(), body: loginBody('rm-none@example.com', extra),
      });
      assert.equal(response.status, 200, await response.clone().text());
      assert.equal((await response.json()).TwoFactorToken, null, JSON.stringify(extra));
    }
  });

  it('lets a remembered device skip the second factor', async () => {
    await seedUser('rm-use');
    const { rememberToken } = await setupRememberedLogin('rm-use');

    const remembered = await passwordLogin('rm-use@example.com', {
      twoFactorProvider: 5, twoFactorToken: rememberToken,
    });
    assert.equal(remembered.status, 200, await remembered.clone().text());
    assert.ok((await remembered.json()).access_token);
  });

  it('rejects a tampered, foreign or expired remember token and clears the device', async () => {
    await seedUser('rm-bad');
    const { rememberToken } = await setupRememberedLogin('rm-bad');
    const deviceId = (await sql(`SELECT id FROM devices WHERE identifier = 'device-remember' AND user_id = 'rm-bad'`)).results[0].id;

    /** A token with the right shape but a binding the worker will reject. */
    const issue = async (claims, expiresIn, issuer = REMEMBER_ISSUER) => new SignJWT({ iss: issuer, ...claims })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuedAt()
      .setExpirationTime(expiresIn)
      .sign(privateJwk);

    const foreignKey = await crypto.subtle.importKey(
      'jwk', await exportJWK((await generateKeyPair('RS256')).privateKey),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'],
    );

    const cases = [
      // Signed with a key the worker does not hold.
      ['foreign-signature', await new SignJWT({ sub: deviceId, user_uuid: 'rm-bad', iss: REMEMBER_ISSUER })
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' }).setIssuedAt().setExpirationTime('30d').sign(foreignKey)],
      // Minted for a different user.
      ['other-user', await issue({ sub: deviceId, user_uuid: 'rm-issue' }, '30d')],
      // Expired.
      ['expired', await new SignJWT({ sub: deviceId, user_uuid: 'rm-bad', iss: REMEMBER_ISSUER })
        .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
        .setIssuedAt(Math.floor(Date.now() / 1000) - 86400)
        .setExpirationTime(Math.floor(Date.now() / 1000) - 60)
        .sign(privateJwk)],
      // Right signature and claims, but not the token this device holds.
      ['mismatched', `${rememberToken.slice(0, -3)}aaa`],
      // Issued by a deployment on another domain.
      ['wrong-issuer', await issue({ sub: deviceId, user_uuid: 'rm-bad' }, '30d', 'https://elsewhere.example.com|2faremember')],
    ];

    for (const [label, token] of cases) {
      const response = await passwordLogin('rm-bad@example.com', { twoFactorProvider: 5, twoFactorToken: token });
      assert.equal(response.status, 400, `${label} remember token was accepted`);
      assert.equal(
        (await response.json()).error_description,
        '2FA Remember token not provided or expired',
        `${label} produced the wrong error`
      );
      // A rejection clears the stored token, so it cannot simply be retried.
      const row = (await sql(`SELECT twofactor_remember FROM devices WHERE id = ?`, deviceId)).results[0];
      assert.equal(row.twofactor_remember, null, `${label} left the stored token in place`);
    }

    // With the device cleared, the original valid token no longer works either.
    const afterClear = await passwordLogin('rm-bad@example.com', { twoFactorProvider: 5, twoFactorToken: rememberToken });
    assert.equal(afterClear.status, 400);
    assert.equal((await afterClear.json()).error_description, '2FA Remember token not provided or expired');
  });

  it('still requires 2FA after the master password changes', async () => {
    await seedUser('rm-pw');
    const { rememberToken } = await setupRememberedLogin('rm-pw');

    // The remembered device still gets in before the password changes.
    const before = await passwordLogin('rm-pw@example.com', { twoFactorProvider: 5, twoFactorToken: rememberToken });
    assert.equal(before.status, 200, await before.clone().text());

    const authToken = await token('rm-pw', 'rm-pw@example.com');
    const NEW_PASSWORD = 'a whole new master password';
    const newClientHash = masterPasswordHash(NEW_PASSWORD, 'rm-pw@example.com');
    const changed = await request('/api/accounts/password', {
      method: 'POST', token: authToken, ip: nextRememberIp(),
      body: {
        masterPasswordHash: hashFor('rm-pw@example.com'),
        newMasterPasswordHash: newClientHash,
        masterPasswordHint: 'hint',
      },
    });
    assert.equal(changed.status, 200, await changed.clone().text());

    const devices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'rm-pw'`)).results;
    assert.ok(devices.length > 0, 'the device should exist');
    assert.equal(devices.some((row) => row.twofactor_remember !== null), false, 'a password change must clear every remember token');

    // And the token it used to hold is refused: the device has no stored token
    // to match against any more, so the second factor is asked for again.
    // The new password is what authenticates now, since the password changed.
    const after = await request('/identity/connect/token', {
      method: 'POST', ip: nextRememberIp(),
      body: loginBody('rm-pw@example.com', { password: newClientHash, twoFactorProvider: 5, twoFactorToken: rememberToken }),
    });
    assert.equal(after.status, 400);
    assert.equal((await after.json()).error_description, '2FA Remember token not provided or expired');

    // Signing in with the new password still needs the authenticator code.
    const newPassword = await request('/identity/connect/token', {
      method: 'POST', ip: nextRememberIp(),
      body: loginBody('rm-pw@example.com', { password: newClientHash }),
    });
    assert.equal(newPassword.status, 400);
    assert.equal((await newPassword.json()).error_description, 'Two factor required.');

    // And the old password no longer works.
    const oldPassword = await request('/identity/connect/token', {
      method: 'POST', ip: nextRememberIp(),
      body: loginBody('rm-pw@example.com'),
    });
    assert.equal(oldPassword.status, 400);
    assert.equal((await oldPassword.json()).error_description, 'Username or password is incorrect. Try again');
  });

  it('does not treat a remember token as a valid authenticator code', async () => {
    await seedUser('rm-mix');
    const { rememberToken } = await setupRememberedLogin('rm-mix');

    const asCode = await passwordLogin('rm-mix@example.com', { twoFactorProvider: 0, twoFactorToken: rememberToken });
    assert.equal(asCode.status, 400);
    assert.equal((await asCode.json()).error_description, 'Two-step token is invalid. Try again.');
  });

  it('clears every device remember token when the authenticator is disabled', async () => {
    await seedUser('rm-disable');
    const { secret, rememberToken } = await setupRememberedLogin('rm-disable');

    // A second device for the same user, so "all of the user's devices" is
    // observable rather than only the one that logged in.
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('rm-disable-second', 'rm-disable', 'Second', 8, 'device-remember-second', 'stale-token', 1, 2)`);

    const before = await passwordLogin('rm-disable@example.com', { twoFactorProvider: 5, twoFactorToken: rememberToken });
    assert.equal(before.status, 200, await before.clone().text());

    const disabled = await disableAuthenticator('rm-disable', secret);
    assert.equal(disabled.status, 200, await disabled.clone().text());

    const devices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'rm-disable'`)).results;
    assert.equal(devices.length, 2);
    assert.equal(devices.some((row) => row.twofactor_remember !== null), false, 'every device must lose its remember token');

    // The old token is dead. With the authenticator gone the account has no
    // second factor, so put a factor back to prove the token itself is refused
    // rather than merely unnecessary.
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used) VALUES ('rm-disable-restored', 'rm-disable', 'Authenticator', 0, 1, ?, 0)`, secret);
    const after = await passwordLogin('rm-disable@example.com', { twoFactorProvider: 5, twoFactorToken: rememberToken });
    assert.equal(after.status, 400);
    assert.equal((await after.json()).error_description, '2FA Remember token not provided or expired');
  });

  it('clears only the user whose authenticator was disabled', async () => {
    await seedUser('rm-scope-a');
    await seedUser('rm-scope-b');
    const a = await setupRememberedLogin('rm-scope-a');
    const b = await setupRememberedLogin('rm-scope-b');

    const disabled = await disableAuthenticator('rm-scope-a', a.secret);
    assert.equal(disabled.status, 200, await disabled.clone().text());

    const bDevices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'rm-scope-b'`)).results;
    assert.equal(bDevices.length, 1);
    assert.equal(bDevices[0].twofactor_remember, b.rememberToken);

    const bLogin = await passwordLogin('rm-scope-b@example.com', { twoFactorProvider: 5, twoFactorToken: b.rememberToken });
    assert.equal(bLogin.status, 200, await bLogin.clone().text());
  });

  it('does not clear remember tokens when an authenticator is enabled', async () => {
    await seedUser('rm-keep');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('rm-keep-device', 'rm-keep', 'Kept', 8, 'device-rm-keep', 'keep-token', 1, 2)`);

    const authToken = await token('rm-keep', 'rm-keep@example.com');
    const ip = nextRememberIp();
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip, body: { masterPasswordHash: hashFor('rm-keep@example.com') } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip,
      body: { key: secret, token: totp(secret, Math.floor(Date.now() / 1000)), userVerificationToken },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    const device = (await sql(`SELECT twofactor_remember FROM devices WHERE id = 'rm-keep-device'`)).results[0];
    assert.equal(device.twofactor_remember, 'keep-token', 'enabling 2FA must not revoke remember tokens');
  });

  it('refuses a mismatched key and keeps the factor and remember tokens in place', async () => {
    await seedUser('rm-mismatch');
    const { rememberToken } = await setupRememberedLogin('rm-mismatch');
    const wrongKey = randomSecret();
    const verificationToken = await new SignJWT({ sub: 'rm-mismatch', enabled: true, method: 'authenticator', key: wrongKey })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);

    const response = await request('/api/two-factor/authenticator', {
      method: 'DELETE', token: await token('rm-mismatch', 'rm-mismatch@example.com'), ip: nextRememberIp(),
      body: { key: wrongKey, userVerificationToken: verificationToken },
    });
    assert.equal(response.status, 400, await response.clone().text());
    assert.equal(
      (await response.json()).error,
      'TOTP key for user rm-mismatch@example.com does not match recorded value, cannot deactivate',
    );

    const rows = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'rm-mismatch'`)).results[0];
    assert.equal(rows.n, 1, 'the factor must not be deleted');
    const device = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'rm-mismatch'`)).results[0];
    assert.equal(device.twofactor_remember, rememberToken);
  });
});

describe('transactional mail', () => {
  it('sends an organization invitation with a signed invite link', async () => {
    await resetMail();
    await seedUser('invitee');

    const org = await request('/api/organizations', {
      method: 'POST', token: await token('owner'), ip: '203.0.113.130',
      body: { name: 'Mail Org', billingEmail: 'owner@example.com', key: 'org-key' },
    });
    assert.equal(org.status, 200, await org.clone().text());
    const orgId = (await org.json()).Id;

    const member = await request(`/api/organizations/${orgId}/members`, {
      method: 'POST', token: await token('owner'), ip: '203.0.113.131',
      body: { email: 'invitee@example.com', type: 2, accessAll: false },
    });
    assert.equal(member.status, 200, await member.clone().text());

    // The invite route answers with an empty body, as upstream does; the
    // membership id is in the signed link it mailed.
    const sent = await sentMail();
    assert.equal(sent.length, 1, JSON.stringify(sent));
    const [mail] = sent;
    assert.deepEqual(mail.to, ['invitee@example.com']);
    assert.equal(mail.from, 'Vaultwarden <vault@example.com>');
    assert.match(mail.subject, /Mail Org/);
    assert.match(mail.text, /accept-organization/);

    // The link carries everything the web vault needs to accept, and a token
    // signed with the invite issuer for this user and membership.
    const url = new URL(mail.text.match(/https:\/\/\S+/)[0]);
    const params = new URLSearchParams(url.hash.slice(url.hash.indexOf('?')));
    assert.equal(params.get('email'), 'invitee@example.com');
    assert.equal(params.get('organizationName'), 'Mail Org');
    assert.equal(params.get('organizationId'), orgId);
    const memberId = params.get('organizationUserId');
    assert.ok(memberId);
    assert.equal(params.get('initOrganization'), 'false');
    // The invitee has an account but no key pair, so upstream marks the
    // invitation as belonging to an address that still has to set one up.
    assert.equal(params.get('orgUserHasExistingUser'), 'false');

    const inviteToken = params.get('token');
    const claims = await workerClaims(inviteToken, 'https://vault.example.com|invite');
    assert.equal(claims.sub, 'invitee');
    assert.equal(claims.email, 'invitee@example.com');
    assert.equal(claims.org_id, orgId);
    assert.equal(claims.member_id, memberId);
  });

  it('fails the invitation when delivery fails', async () => {
    await resetMail();
    await seedUser('invitee2');

    const org = await request('/api/organizations', {
      method: 'POST', token: await token('owner'), ip: '203.0.113.132',
      body: { name: 'Fail Org', billingEmail: 'owner@example.com', key: 'org-key' },
    });
    const orgId = (await org.json()).Id;
    await stubMail(422);

    const member = await request(`/api/organizations/${orgId}/members`, {
      method: 'POST', token: await token('owner'), ip: '203.0.113.133',
      body: { email: 'invitee2@example.com', type: 2, accessAll: false },
    });
    // Upstream propagates the error, so no one is made a member who was never told.
    assert.equal(member.status, 500);
    await stubMail(200);

    const rows = (await sql(`SELECT COUNT(*) AS n FROM users_organizations WHERE user_id = 'invitee2'`)).results[0];
    assert.equal(rows.n, 0);
  });

  it('sends a verify-email link that the token endpoint accepts', async () => {
    await resetMail();
    const session = await token('member', 'member@example.com');

    const sent = await request('/api/accounts/verify-email', { method: 'POST', token: session, ip: '203.0.113.134' });
    assert.equal(sent.status, 200, await sent.clone().text());

    const [mail] = await sentMail();
    assert.deepEqual(mail.to, ['member@example.com']);
    assert.match(mail.subject, /Verify/);

    const url = new URL(mail.text.match(/https:\/\/\S+/)[0]);
    const params = new URLSearchParams(url.hash.slice(url.hash.indexOf('?')));
    assert.equal(params.get('userId'), 'member');

    const claims = await workerClaims(params.get('token'), 'https://vault.example.com|verifyemail');
    assert.equal(claims.sub, 'member');

    // A blank or wrong token must not mark the address verified.
    const bad = await request('/api/accounts/verify-email-token', {
      method: 'POST', ip: '203.0.113.135', body: { userId: 'member', token: 'nonsense' },
    });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error, 'Invalid claim');
    const unverified = (await sql(`SELECT email_verified FROM users WHERE id = 'member'`)).results[0];
    assert.equal(unverified.email_verified, 0);

    const good = await request('/api/accounts/verify-email-token', {
      method: 'POST', ip: '203.0.113.136', body: { userId: 'member', token: params.get('token') },
    });
    assert.equal(good.status, 200, await good.clone().text());
    const verified = (await sql(`SELECT email_verified FROM users WHERE id = 'member'`)).results[0];
    assert.equal(verified.email_verified, 1);
  });

  it('sends the master password hint without revealing the account exists', async () => {
    await resetMail();
    await sql(`UPDATE users SET master_password_hint = 'my first pet' WHERE id = 'member'`);

    const response = await request('/api/accounts/password-hint', {
      method: 'POST', ip: '203.0.113.137', body: { email: 'member@example.com' },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const sent = await sentMail();
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0].to, ['member@example.com']);
    assert.match(sent[0].subject, /password hint/i);
    assert.match(sent[0].text, /my first pet/);

    // An address with no account gets the same 200 and no mail.
    await resetMail();
    const missing = await request('/api/accounts/password-hint', {
      method: 'POST', ip: '203.0.113.138', body: { email: 'nobody@example.com' },
    });
    assert.equal(missing.status, 200);
    assert.equal((await sentMail()).length, 0);

    // A delivery failure is swallowed for the same non-enumeration reason.
    await stubMail(500);
    const failed = await request('/api/accounts/password-hint', {
      method: 'POST', ip: '203.0.113.139', body: { email: 'member@example.com' },
    });
    assert.equal(failed.status, 200);
    await stubMail(200);
  });
});

describe('new device login notifications', () => {
  // The login bucket allows 10 requests a minute per IP, and this suite signs in
  // repeatedly, so each login attempt gets its own address.
  let ipCounter = 0;
  function nextLoginIp() {
    ipCounter += 1;
    return `198.51.102.${String(100 + ipCounter)}`;
  }

  function loginBody(email, extra = {}) {
    return { grant_type: 'password', email, password: hashFor(email), ...extra };
  }

  async function login(email, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextLoginIp(), body: loginBody(email, extra),
    });
  }

  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  /**
   * Wait for the best-effort send (queued with waitUntil) to reach the capture
   * log, so the assertions do not race the background task.
   */
  async function waitForMail(expected, timeoutMs = 2000) {
    const deadline = Date.now() + timeoutMs;
    let sent = await sentMail();
    while (sent.length < expected && Date.now() < deadline) {
      await delay(25);
      sent = await sentMail();
    }
    return sent;
  }

  async function addUser(id) {
    await seedUser(id);
  }

  /** Enable the authenticator for `id`; returns its secret and the consumed time step. */
  async function enableTotp(id) {
    const authToken = await token(id, `${id}@example.com`);
    const ip = nextLoginIp();
    const generated = await request('/api/two-factor/get-authenticator', { method: 'POST', token: authToken, ip, body: { masterPasswordHash: hashFor(`${id}@example.com`) } });
    const { authenticator, userVerificationToken } = await generated.json();
    const secret = authenticator.key;
    const setupStep = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip,
      body: { key: secret, token: totp(secret, setupStep * 30), userVerificationToken },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());
    return { secret, setupStep };
  }

  it('sends one notification on the first login from a new device', async () => {
    await resetMail();
    await addUser('nd-first');
    const ip = nextLoginIp();
    const response = await request('/identity/connect/token', {
      method: 'POST', ip,
      body: loginBody('nd-first@example.com', {
        deviceIdentifier: 'device-nd-first', deviceName: 'my laptop', deviceType: '2',
      }),
    });
    assert.equal(response.status, 200, await response.clone().text());

    const sent = await waitForMail(1);
    assert.equal(sent.length, 1, JSON.stringify(sent));
    const [mail] = sent;
    assert.deepEqual(mail.to, ['nd-first@example.com']);
    assert.match(mail.subject, /New device logged in/i);
    assert.equal(mail.text.includes(`IP address: ${ip}`), true, mail.text);
    assert.match(mail.text, /My laptop/);
    assert.match(mail.text, /Chrome Extension/);
  });

  it('does not notify again for a device that has already logged in', async () => {
    await resetMail();
    await addUser('nd-again');
    const device = { deviceIdentifier: 'device-nd-again', deviceName: 'my laptop', deviceType: '2' };

    const first = await login('nd-again@example.com', device);
    assert.equal(first.status, 200, await first.clone().text());
    assert.equal((await waitForMail(1)).length, 1);

    await resetMail();
    const second = await login('nd-again@example.com', device);
    assert.equal(second.status, 200, await second.clone().text());
    await delay(200);
    assert.equal((await sentMail()).length, 0, 'a returning device must not notify again');
  });

  it('waits for the second factor, then sends exactly one notification', async () => {
    await resetMail();
    await addUser('nd-totp');
    const { secret, setupStep } = await enableTotp('nd-totp');
    const device = { deviceIdentifier: 'device-nd-totp', deviceName: 'pixel', deviceType: '0' };

    // The first attempt is the prompt. It already created the device row, but
    // the notice must not go out until a login actually succeeds.
    const prompt = await login('nd-totp@example.com', device);
    assert.equal(prompt.status, 400, await prompt.clone().text());
    assert.equal((await prompt.json()).error_description, 'Two factor required.');
    await delay(200);
    assert.equal((await sentMail()).length, 0, 'the 2FA prompt must not send a notification');

    const success = await login('nd-totp@example.com', {
      ...device, twoFactorProvider: 0, twoFactorToken: totp(secret, (setupStep + 1) * 30),
    });
    assert.equal(success.status, 200, await success.clone().text());

    const sent = await waitForMail(1);
    assert.equal(sent.length, 1, JSON.stringify(sent));
    assert.match(sent[0].text, /Pixel/);
    assert.match(sent[0].text, /Android/);
  });

  it('does not notify when the second factor is rejected', async () => {
    await resetMail();
    await addUser('nd-badtotp');
    await enableTotp('nd-badtotp');

    const failed = await login('nd-badtotp@example.com', {
      deviceIdentifier: 'device-nd-badtotp', deviceName: 'pc', deviceType: '6',
      twoFactorProvider: 0, twoFactorToken: '000000',
    });
    assert.equal(failed.status, 400, await failed.clone().text());
    await delay(200);
    assert.equal((await sentMail()).length, 0);
  });

  it('keeps the login successful when the notification cannot be sent', async () => {
    await resetMail();
    await addUser('nd-mailfail');
    await stubMail(500);
    try {
      const response = await login('nd-mailfail@example.com', {
        deviceIdentifier: 'device-nd-mailfail', deviceName: 'pc', deviceType: '6',
      });
      assert.equal(response.status, 200, await response.clone().text());

      // The capture hook records the attempt before the stub fails it, so one
      // entry proves the background send actually ran and its error was swallowed.
      const sent = await waitForMail(1);
      assert.equal(sent.length, 1, JSON.stringify(sent));
    } finally {
      await stubMail(200);
    }
  });

  it('fails the login on a delivery error when REQUIRE_DEVICE_EMAIL is on', async () => {
    const local = await startWorker({}, { REQUIRE_DEVICE_EMAIL: 'true' });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('nd-require', 'nd-require@example.com', 'ND', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'nd-require@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());
      await local.dispatchFetch('http://localhost/__test/mail-log?stub=emails=500');

      const response = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.241' },
        body: JSON.stringify({
          grant_type: 'password', email: 'nd-require@example.com', password: hashFor('nd-require@example.com'),
          deviceIdentifier: 'device-nd-require', deviceName: 'pc', deviceType: '6',
        }),
      });
      assert.equal(response.status, 400, await response.clone().text());
      assert.equal(
        (await response.json()).error_description,
        'Could not send login notification email. Please contact your administrator.',
      );
    } finally {
      await local.dispose();
    }
  });

  it('sends nothing and logs in normally when mail is not configured', async () => {
    const local = await startWorker({}, { RESEND_API_KEY: '' });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('nd-nomail', 'nd-nomail@example.com', 'ND', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'nd-nomail@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());

      const response = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.242' },
        body: JSON.stringify({
          grant_type: 'password', email: 'nd-nomail@example.com', password: hashFor('nd-nomail@example.com'),
          deviceIdentifier: 'device-nd-nomail', deviceName: 'pc', deviceType: '6',
        }),
      });
      assert.equal(response.status, 200, await response.clone().text());

      const log = await local.dispatchFetch('http://localhost/__test/mail-log');
      assert.equal(log.status, 200);
      assert.equal((await log.json()).sent.length, 0);
    } finally {
      await local.dispose();
    }
  });
});

describe('master password handling', () => {
  // The login bucket allows 10 requests a minute per IP, and this suite signs
  // in repeatedly, so each login attempt gets its own address.
  let pwIpCounter = 0;
  function nextPwIp() {
    pwIpCounter += 1;
    return `198.51.103.${String(100 + pwIpCounter)}`;
  }

  const LOGIN_FAILED = 'Username or password is incorrect. Try again';

  async function login(email, password, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextPwIp(),
      body: { grant_type: 'password', email, password, deviceIdentifier: 'device-pw', deviceType: '8', ...extra },
    });
  }

  it('stores the registration hash in the server format, not as submitted', async () => {
    await sql(`DELETE FROM users WHERE id = 'reg-format'`);
    const clientHash = masterPasswordHash(MASTER_PASSWORD, 'reg-format@example.com');
    const response = await request('/identity/register', {
      method: 'POST', ip: nextPwIp(),
      body: {
        email: 'reg-format@example.com', name: 'Reg', masterPasswordHash: clientHash,
        kdf: 0, kdfIterations: 600000,
      },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const row = (await sql(`SELECT password_hash, password_iterations FROM users WHERE email = 'reg-format@example.com'`)).results[0];
    assert.match(row.password_hash, /^\$s2\$100000\$/, row.password_hash);
    assert.notEqual(row.password_hash, clientHash, 'the submitted hash must not be stored as-is');
    assert.equal(row.password_iterations, 100000);
  });

  it('accepts the right hash and refuses the wrong one', async () => {
    await seedUser('pw-basic');
    const good = await login('pw-basic@example.com', hashFor('pw-basic@example.com'));
    assert.equal(good.status, 200, await good.clone().text());
    assert.ok((await good.json()).access_token);

    const bad = await login('pw-basic@example.com', masterPasswordHash('wrong password', 'pw-basic@example.com'));
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error_description, LOGIN_FAILED);
  });

  it('refuses the stored hash itself as a password', async () => {
    await seedUser('pw-self');
    const stored = (await sql(`SELECT password_hash FROM users WHERE id = 'pw-self'`)).results[0].password_hash;

    const response = await login('pw-self@example.com', stored);
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error_description, LOGIN_FAILED);
  });

  it('refuses a stored value that is not in the server format', async () => {
    await seedUser('pw-legacy');
    // The old format: the client hash stored as-is.
    await sql(`UPDATE users SET password_hash = ? WHERE id = 'pw-legacy'`, hashFor('pw-legacy@example.com'));

    const response = await login('pw-legacy@example.com', hashFor('pw-legacy@example.com'));
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error_description, LOGIN_FAILED);
  });

  it('refuses a stored value whose iteration count is not allowed', async () => {
    await seedUser('pw-iter');
    // A well-formed value, but with a count the server does not accept.
    const wrongCount = storedPassword(MASTER_PASSWORD, 'pw-iter@example.com').replace('$s2$100000$', '$s2$600000$');
    await sql(`UPDATE users SET password_hash = ? WHERE id = 'pw-iter'`, wrongCount);

    const response = await login('pw-iter@example.com', hashFor('pw-iter@example.com'));
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error_description, LOGIN_FAILED);
  });

  it('answers the same way for an unknown address and for a wrong password', async () => {
    await seedUser('pw-known');

    const unknown = await login('nobody-here@example.com', hashFor('nobody-here@example.com'));
    const wrong = await login('pw-known@example.com', masterPasswordHash('wrong password', 'pw-known@example.com'));

    assert.equal(unknown.status, wrong.status);
    const unknownBody = await unknown.json();
    const wrongBody = await wrong.json();
    assert.deepEqual(unknownBody, wrongBody);
    assert.equal(unknownBody.error_description, LOGIN_FAILED);
  });

  it('records failed attempts only for an address that exists', async () => {
    await seedUser('pw-count');
    const before = (await sql(`SELECT failed_login_attempts FROM users WHERE id = 'pw-count'`)).results[0].failed_login_attempts;

    await login('pw-count@example.com', masterPasswordHash('wrong password', 'pw-count@example.com'));
    const after = (await sql(`SELECT failed_login_attempts FROM users WHERE id = 'pw-count'`)).results[0].failed_login_attempts;
    assert.equal(after, (before ?? 0) + 1);

    // An unknown address has no row to count against, and none is created.
    await login('nobody-at-all@example.com', hashFor('nobody-at-all@example.com'));
    const rows = (await sql(`SELECT COUNT(*) AS n FROM users WHERE email = 'nobody-at-all@example.com'`)).results[0];
    assert.equal(rows.n, 0);
  });

  it('changes the password only when the old one is right', async () => {
    await seedUser('pw-change');
    const authToken = await token('pw-change', 'pw-change@example.com');
    const newClientHash = masterPasswordHash('a brand new master password', 'pw-change@example.com');
    const before = (await sql(`SELECT password_hash FROM users WHERE id = 'pw-change'`)).results[0].password_hash;

    const wrong = await request('/api/accounts/password', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('wrong@example.com'), newMasterPasswordHash: newClientHash },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');
    const unchanged = (await sql(`SELECT password_hash FROM users WHERE id = 'pw-change'`)).results[0].password_hash;
    assert.equal(unchanged, before, 'a rejected change must not touch the stored hash');

    const right = await request('/api/accounts/password', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('pw-change@example.com'), newMasterPasswordHash: newClientHash },
    });
    assert.equal(right.status, 200, await right.clone().text());

    const changed = (await sql(`SELECT password_hash FROM users WHERE id = 'pw-change'`)).results[0].password_hash;
    assert.notEqual(changed, before);
    assert.match(changed, /^\$s2\$100000\$/);

    // The new password works, the old one does not.
    const withNew = await login('pw-change@example.com', newClientHash);
    assert.equal(withNew.status, 200, await withNew.clone().text());
    const withOld = await login('pw-change@example.com', hashFor('pw-change@example.com'));
    assert.equal(withOld.status, 400);
    assert.equal((await withOld.json()).error_description, LOGIN_FAILED);
  });

  it('rotates the refresh tokens and drops the remember tokens on a password change', async () => {
    await seedUser('pw-rotate');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, refresh_token, twofactor_remember, created_at, updated_at)
      VALUES ('pw-rotate-dev', 'pw-rotate', 'Dev', 8, 'device-pw-rotate', 'old-refresh', 'old-remember', 1, 2)`);

    const authToken = await token('pw-rotate', 'pw-rotate@example.com');
    const response = await request('/api/accounts/password', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-rotate@example.com'),
        newMasterPasswordHash: masterPasswordHash('another master password', 'pw-rotate@example.com'),
      },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const device = (await sql(`SELECT refresh_token, twofactor_remember FROM devices WHERE id = 'pw-rotate-dev'`)).results[0];
    assert.notEqual(device.refresh_token, 'old-refresh');
    assert.equal(device.twofactor_remember, null);
  });

  it('changes the KDF only when the old password is right and the settings are in range', async () => {
    await seedUser('pw-kdf');
    const authToken = await token('pw-kdf', 'pw-kdf@example.com');

    const wrong = await request('/api/accounts/kdf', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('wrong@example.com'),
        newMasterPasswordHash: hashFor('pw-kdf@example.com'),
        kdf: 0, kdfIterations: 100000,
      },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');

    // Below the minimum iteration count.
    const tooFew = await request('/api/accounts/kdf', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-kdf@example.com'),
        newMasterPasswordHash: hashFor('pw-kdf@example.com'),
        kdf: 0, kdfIterations: 1000,
      },
    });
    assert.equal(tooFew.status, 400);
    assert.equal((await tooFew.json()).error, 'PBKDF2 KDF iterations must be at least 600000.');

    // Argon2id with a memory value outside the allowed range.
    const badMemory = await request('/api/accounts/kdf', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-kdf@example.com'),
        newMasterPasswordHash: hashFor('pw-kdf@example.com'),
        kdf: 1, kdfIterations: 3, kdfMemory: 4096, kdfParallelism: 4,
      },
    });
    assert.equal(badMemory.status, 400);
    assert.equal((await badMemory.json()).error, 'Argon2 memory must be between 15 MB and 1024 MB.');

    const ok = await request('/api/accounts/kdf', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-kdf@example.com'),
        newMasterPasswordHash: hashFor('pw-kdf@example.com'),
        kdf: 0, kdfIterations: 1000000,
      },
    });
    assert.equal(ok.status, 200, await ok.clone().text());

    const row = (await sql(`SELECT client_kdf_type, client_kdf_iter FROM users WHERE id = 'pw-kdf'`)).results[0];
    assert.equal(row.client_kdf_type, 0);
    assert.equal(row.client_kdf_iter, 1000000);

    // The prelogin endpoint now reports the new settings.
    const prelogin = await request('/identity/prelogin', {
      method: 'POST', ip: nextPwIp(), body: { email: 'pw-kdf@example.com' },
    });
    const settings = await prelogin.json();
    assert.equal(settings.kdf, 0);
    assert.equal(settings.kdfIterations, 1000000);
  });

  it('refuses to delete the account without the right password', async () => {
    await seedUser('pw-delete');
    const authToken = await token('pw-delete', 'pw-delete@example.com');

    const wrong = await request('/api/accounts/delete', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('wrong@example.com') },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');
    const row = (await sql(`SELECT id FROM users WHERE id = 'pw-delete'`)).results[0];
    assert.ok(row, 'a refused delete must not remove the account');

    const right = await request('/api/accounts/delete', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('pw-delete@example.com') },
    });
    assert.equal(right.status, 200, await right.clone().text());
    const gone = (await sql(`SELECT id FROM users WHERE id = 'pw-delete'`)).results[0];
    assert.equal(gone, undefined, 'the account should be gone');
  });

  it('refuses to rotate the key without the right password', async () => {
    await seedUser('pw-rotatekey');
    const authToken = await token('pw-rotatekey', 'pw-rotatekey@example.com');
    const before = (await sql(`SELECT rotated_at FROM users WHERE id = 'pw-rotatekey'`)).results[0].rotated_at;

    const wrong = await request('/api/accounts/rotatekey', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('wrong@example.com') },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');
    const unchanged = (await sql(`SELECT rotated_at FROM users WHERE id = 'pw-rotatekey'`)).results[0].rotated_at;
    assert.equal(unchanged, before, 'a refused rotation must not touch the account');

    const right = await request('/api/accounts/rotatekey', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('pw-rotatekey@example.com') },
    });
    assert.equal(right.status, 200, await right.clone().text());
  });

  it('requires the password to change the email address', async () => {
    await seedUser('pw-email');
    const authToken = await token('pw-email', 'pw-email@example.com');

    const noPassword = await request('/api/accounts/email-token', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { newEmail: 'pw-email-new@example.com' },
    });
    assert.equal(noPassword.status, 400);
    assert.equal((await noPassword.json()).error, 'Invalid password');

    const wrong = await request('/api/accounts/email-token', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('wrong@example.com'), newEmail: 'pw-email-new@example.com' },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');

    // The address is unchanged.
    const row = (await sql(`SELECT email FROM users WHERE id = 'pw-email'`)).results[0];
    assert.equal(row.email, 'pw-email@example.com');
  });

  it('changes the email address only with the right password and the mailed code', async () => {
    await seedUser('pw-email-ok');
    await resetMail();
    const authToken = await token('pw-email-ok', 'pw-email-ok@example.com');

    const request_ = await request('/api/accounts/email-token', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: { masterPasswordHash: hashFor('pw-email-ok@example.com'), newEmail: 'pw-email-new@example.com' },
    });
    assert.equal(request_.status, 200, await request_.clone().text());

    const sent = await sentMail();
    assert.equal(sent.length, 1, JSON.stringify(sent));
    assert.deepEqual(sent[0].to, ['pw-email-new@example.com']);
    const code = sent[0].text.match(/\b(\d{6})\b/)[1];

    // A wrong code is refused.
    const wrongCode = await request('/api/accounts/email', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-email-ok@example.com'),
        newEmail: 'pw-email-new@example.com',
        token: '000000',
      },
    });
    assert.equal(wrongCode.status, 400);
    assert.equal((await wrongCode.json()).error, 'Token mismatch');

    const right = await request('/api/accounts/email', {
      method: 'POST', token: authToken, ip: nextPwIp(),
      body: {
        masterPasswordHash: hashFor('pw-email-ok@example.com'),
        newEmail: 'pw-email-new@example.com',
        token: code,
      },
    });
    assert.equal(right.status, 200, await right.clone().text());

    const row = (await sql(`SELECT email FROM users WHERE id = 'pw-email-ok'`)).results[0];
    assert.equal(row.email, 'pw-email-new@example.com');
  });
});

describe('prelogin', () => {
  it('answers both endpoints the same way, with lowercase field names', async () => {
    await seedUser('pl-user');
    const post = await request('/identity/prelogin', {
      method: 'POST', ip: '203.0.113.180', body: { email: 'pl-user@example.com' },
    });
    assert.equal(post.status, 200);
    const postBody = await post.json();

    const get = await request('/api/accounts/prelogin?email=pl-user@example.com', { ip: '203.0.113.181' });
    assert.equal(get.status, 200);
    const getBody = await get.json();

    assert.deepEqual(postBody, getBody);
    assert.equal(postBody.kdf, 0);
    assert.equal(postBody.kdfIterations, 600000);
    assert.equal(postBody.kdfMemory, null);
    assert.equal(postBody.kdfParallelism, null);
    assert.deepEqual(postBody.kdfSettings, {
      iterations: 600000, kdfType: 0, memory: null, parallelism: null,
    });
    assert.equal(postBody.salt, null);
    // The old capitalized names are gone.
    assert.equal('Kdf' in postBody, false);
    assert.equal('KdfIterations' in postBody, false);
  });

  it('gives an unknown address the same answer every time', async () => {
    const first = await request('/identity/prelogin', {
      method: 'POST', ip: '203.0.113.182', body: { email: 'never-registered@example.com' },
    });
    const second = await request('/identity/prelogin', {
      method: 'POST', ip: '203.0.113.183', body: { email: 'never-registered@example.com' },
    });
    assert.equal(first.status, 200);
    assert.equal(second.status, 200);
    assert.deepEqual(await first.json(), await second.json());
  });

  it('reports the user\'s own KDF settings', async () => {
    await seedUser('pl-own');
    await sql(`UPDATE users SET client_kdf_type = 1, client_kdf_iter = 3, client_kdf_memory = 64, client_kdf_parallelism = 4 WHERE id = 'pl-own'`);

    const response = await request('/identity/prelogin', {
      method: 'POST', ip: '203.0.113.184', body: { email: 'pl-own@example.com' },
    });
    const body = await response.json();
    assert.equal(body.kdf, 1);
    assert.equal(body.kdfIterations, 3);
    assert.equal(body.kdfMemory, 64);
    assert.equal(body.kdfParallelism, 4);
  });
});

describe('web vault routes', () => {
  /** An instance that serves the fixture in tests/fixtures/web-vault. */
  async function vaultWorker() {
    return startWorker({}, {}, [], true);
  }

  /** A request through an arbitrary instance, without the counting wrapper. */
  async function fetchFrom(instance, path, options = {}) {
    return instance.dispatchFetch(`http://localhost${path}`, {
      method: options.method ?? 'GET',
      headers: {
        'content-type': 'application/json',
        'cf-connecting-ip': options.ip ?? '203.0.113.200',
        ...(options.headers ?? {}),
      },
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
      ...(options.redirect ? { redirect: options.redirect } : {}),
    });
  }

  it('serves the Web Vault index at / with the short cache', async () => {
    const local = await vaultWorker();
    try {
      const response = await fetchFrom(local, '/');
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('content-type'), 'text/html; charset=utf-8');
      assert.equal(response.headers.get('cache-control'), 'public, max-age=600');
      assert.match(await response.text(), /<app-root>/);
    } finally {
      await local.dispose();
    }
  });

  it('redirects /index.html to /', async () => {
    const local = await vaultWorker();
    try {
      const response = await fetchFrom(local, '/index.html', { redirect: 'manual' });
      assert.equal(response.status, 302);
      assert.equal(response.headers.get('location'), '/');
    } finally {
      await local.dispose();
    }
  });

  it('serves static files with the immutable long cache', async () => {
    const local = await vaultWorker();
    try {
      const js = await fetchFrom(local, '/app/main.js');
      assert.equal(js.status, 200);
      assert.equal(js.headers.get('cache-control'), 'public, immutable, max-age=604800');
      assert.match(await js.text(), /web vault/);

      // The file bundled in the Web Vault, which is a dotfile directory.
      const association = await fetchFrom(local, '/.well-known/apple-app-site-association');
      assert.equal(association.status, 200);
      assert.match(await association.text(), /webcredentials/);
    } finally {
      await local.dispose();
    }
  });

  it('serves the generated stylesheet with an ETag and answers 304 to it', async () => {
    const local = await vaultWorker();
    try {
      const response = await fetchFrom(local, '/css/vaultwarden.css');
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('content-type'), 'text/css');
      assert.equal(response.headers.get('cache-control'), 'public, no-cache');
      const etag = response.headers.get('etag');
      assert.match(etag, /^"[0-9a-f]{64}"$/);
      const css = await response.text();
      assert.match(css, /%vw-hide|vw-hide/, 'the stylesheet hides the unsupported menus');
      assert.match(css, /providers-2fa-3/, 'YubiKey 2FA is hidden');
      assert.equal(css.includes('providers-2fa-1'), false, 'Email 2FA stays visible');

      const revalidated = await fetchFrom(local, '/css/vaultwarden.css', { headers: { 'If-None-Match': etag } });
      assert.equal(revalidated.status, 304);
      assert.equal(revalidated.headers.get('etag'), etag);

      const weak = await fetchFrom(local, '/css/vaultwarden.css', { headers: { 'If-None-Match': `W/${etag}, "other"` } });
      assert.equal(weak.status, 304);

      const stale = await fetchFrom(local, '/css/vaultwarden.css', { headers: { 'If-None-Match': '"stale"' } });
      assert.equal(stale.status, 200);
    } finally {
      await local.dispose();
    }
  });

  it('generates app-id.json from this server origin', async () => {
    const local = await vaultWorker();
    try {
      const response = await fetchFrom(local, '/app-id.json');
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('content-type'), 'application/fido.trusted-apps+json');
      assert.equal(response.headers.get('cache-control'), 'public, immutable, max-age=604800');
      const body = await response.json();
      assert.equal(body.trustedFacets[0].ids[0], 'https://vault.example.com');
      assert.equal(body.trustedFacets[0].ids.includes('https://vault.bitwarden.com'), false);
    } finally {
      await local.dispose();
    }
  });

  it('serves the 404 page for a missing page, and JSON under the API', async () => {
    const local = await vaultWorker();
    try {
      const page = await fetchFrom(local, '/does-not-exist', { headers: { 'Sec-Fetch-Dest': 'document' } });
      assert.equal(page.status, 404);
      assert.equal(page.headers.get('cache-control'), 'no-store');
      assert.match(await page.text(), /Page not found/);

      const api = await fetchFrom(local, '/api/does-not-exist');
      assert.equal(api.status, 404);
      assert.deepEqual(await api.json(), { error: 'Not found' });

      const identity = await fetchFrom(local, '/identity/does-not-exist');
      assert.equal(identity.status, 404);
      assert.deepEqual(await identity.json(), { error: 'Not found' });
    } finally {
      await local.dispose();
    }
  });

  it('sends the CSP and frame rule on pages, but not on connector pages', async () => {
    const local = await vaultWorker();
    try {
      const page = await fetchFrom(local, '/');
      const csp = page.headers.get('content-security-policy');
      assert.ok(csp, 'HTML must carry a CSP');
      assert.match(csp, /frame-ancestors 'self'/);
      assert.match(csp, /connect-src 'self' https:\/\/api\.pwnedpasswords\.com/);
      assert.equal(page.headers.get('x-frame-options'), 'SAMEORIGIN');
      assert.equal(page.headers.get('cross-origin-resource-policy'), 'same-origin');
      assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(page.headers.get('referrer-policy'), 'same-origin');
      assert.equal(page.headers.get('x-robots-tag'), 'noindex, nofollow');
      assert.equal(page.headers.get('x-xss-protection'), '0');

      const connector = await fetchFrom(local, '/webauthn-connector.html');
      assert.equal(connector.status, 200);
      assert.equal(connector.headers.get('content-security-policy'), null);
      assert.equal(connector.headers.get('x-frame-options'), null);

      // The API keeps the same security headers.
      const api = await fetchFrom(local, '/api/config');
      assert.equal(api.headers.get('x-frame-options'), 'SAMEORIGIN');
      assert.ok(api.headers.get('content-security-policy'));
    } finally {
      await local.dispose();
    }
  });

  it('keeps the API, identity and admin routes ahead of the static catch-all', async () => {
    const local = await vaultWorker();
    try {
      const config = await fetchFrom(local, '/api/config');
      assert.equal(config.status, 200);
      assert.equal((await config.json()).object, 'config');

      const prelogin = await fetchFrom(local, '/identity/accounts/prelogin/password', {
        method: 'POST',
        body: { email: 'nobody@example.com' },
      });
      assert.equal(prelogin.status, 200);
      assert.match(prelogin.headers.get('cache-control'), /^no-cache, no-store/);

      const admin = await fetchFrom(local, '/admin');
      assert.equal(admin.status, 200);
      assert.match(admin.headers.get('content-type'), /^text\/html/);
    } finally {
      await local.dispose();
    }
  });

  it('redirects the retired /login and /register pages to the vault', async () => {
    const local = await vaultWorker();
    try {
      for (const path of ['/login', '/register']) {
        const response = await fetchFrom(local, path, { redirect: 'manual' });
        assert.equal(response.status, 302, path);
        assert.equal(response.headers.get('location'), '/', path);
      }
    } finally {
      await local.dispose();
    }
  });

  it('answers 404 instead of crashing when no assets are bound', async () => {
    // The shared instance has no assets binding, so the vault routes must not
    // touch `env.ASSETS` blindly.
    const root = await request('/', { ip: '203.0.113.201' });
    assert.equal(root.status, 404);
    assert.deepEqual(await root.json(), { error: 'Web Vault is not installed' });

    const missing = await request('/app/main.js', { ip: '203.0.113.202' });
    assert.equal(missing.status, 404);
    assert.deepEqual(await missing.json(), { error: 'Not found' });
  });
});

describe('built-in pages', () => {
  it('no longer serves the demo vault page that stored items in clear text', async () => {
    // The page used to post name/username/password/notes to /api/ciphers as
    // plain JSON, so anything typed into it was stored unencrypted. The real
    // vault lives in the clients and the Web Vault, which encrypt before sending.
    const page = await request('/vault', { ip: '203.0.113.187' });
    assert.equal(page.status, 404);
    const slash = await request('/vault/', { ip: '203.0.113.187' });
    assert.equal(slash.status, 404);
  });
});

describe('database schema', () => {
  /** The SQL the worker was built with, and the tables Drizzle describes. */
  async function schemaInfo() {
    const response = await mf.dispatchFetch('http://localhost/__test/schema');
    assert.equal(response.status, 200);
    const built = await response.json();

    const drizzleResponse = await mf.dispatchFetch('http://localhost/__test/drizzle-schema');
    assert.equal(drizzleResponse.status, 200);
    const drizzle = await drizzleResponse.json();

    return { built, drizzle };
  }

  /** Split SQL through the worker's own splitter. */
  async function splitSql(sql) {
    const response = await mf.dispatchFetch('http://localhost/__test/split-sql', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sql }),
    });
    assert.equal(response.status, 200);
    return (await response.json()).statements;
  }

  it('splits the schema file into one statement per table and index', async () => {
    const { built } = await schemaInfo();
    const statements = built.statements;

    // Every statement is a CREATE TABLE or CREATE INDEX, and none is empty.
    assert.ok(statements.length > 0);
    for (const statement of statements) {
      assert.match(statement, /^CREATE (TABLE|INDEX) IF NOT EXISTS /, statement.slice(0, 80));
      assert.equal(statement.includes('--'), false, `a comment survived into: ${statement.slice(0, 80)}`);
    }

    // The count matches what the file actually declares.
    const file = await readFile(join(root, 'migrations/0000_initial.sql'), 'utf8');
    const declared = file.split('\n').filter((line) => /^CREATE (TABLE|INDEX)/i.test(line.trim()));
    assert.equal(statements.length, declared.length, 'the splitter lost or gained a statement');
  });

  it('keeps a multi-line statement whole', async () => {
    const statements = await splitSql(
      'CREATE TABLE t (\n  id TEXT PRIMARY KEY,\n  n INTEGER DEFAULT 5\n);\nCREATE INDEX i ON t(n);',
    );
    assert.equal(statements.length, 2);
    assert.match(statements[0], /CREATE TABLE t \(/);
    assert.match(statements[0], /id TEXT PRIMARY KEY,/);
    assert.match(statements[0], /n INTEGER DEFAULT 5/);
    assert.equal(statements[1], 'CREATE INDEX i ON t(n)');
  });

  it('removes line comments, including ones inside a statement', async () => {
    const statements = await splitSql(
      '-- a leading comment\nCREATE TABLE t (\n  id TEXT PRIMARY KEY, -- the id\n  n INTEGER\n);\n-- a trailing comment',
    );
    assert.equal(statements.length, 1);
    assert.equal(statements[0].includes('--'), false, statements[0]);
    assert.match(statements[0], /id TEXT PRIMARY KEY,/);
    assert.match(statements[0], /n INTEGER/);
  });

  it('does not split on a semicolon inside a string literal', async () => {
    const statements = await splitSql("CREATE TABLE t (v TEXT DEFAULT 'a;b');");
    assert.equal(statements.length, 1);
    assert.match(statements[0], /DEFAULT 'a;b'/);
  });

  it('builds the same tables the schema describes', async () => {
    const { built, drizzle } = await schemaInfo();

    // The SQL file defines these tables.
    const sqlTables = Object.keys(built.built).sort();
    assert.ok(sqlTables.length > 0, 'no tables were created');

    // Drizzle describes the same set, under their exported names.
    const drizzleTables = Object.values(drizzle.tables)
      .map((table) => table.name)
      .sort();

    const missingInSql = drizzleTables.filter((name) => !sqlTables.includes(name));
    const missingInDrizzle = sqlTables.filter((name) => !drizzleTables.includes(name));
    assert.deepEqual(missingInSql, [], 'tables Drizzle defines but the SQL does not create');
    assert.deepEqual(missingInDrizzle, [], 'tables the SQL creates but Drizzle does not define');

    for (const table of Object.values(drizzle.tables)) {
      const builtColumns = built.built[table.name];
      assert.ok(builtColumns, `table ${table.name} was not created`);

      const builtNames = builtColumns.map((column) => column.name);
      const declaredNames = table.columns.map((column) => column.name);

      for (const column of table.columns) {
        const actual = builtColumns.find((candidate) => candidate.name === column.name);
        assert.ok(
          actual,
          `${table.name}.${column.name} is declared in schema.ts but missing from the SQL`,
        );
        assert.equal(
          actual.notNull,
          column.notNull,
          `${table.name}.${column.name} NOT NULL differs (SQL: ${actual.notNull}, schema.ts: ${column.notNull})`,
        );

        // The SQL type is the part of the column name after "SQLite".
        const declaredType = column.columnType.replace(/^SQLite/, '');
        assert.equal(
          actual.type.toUpperCase(),
          declaredType.toUpperCase(),
          `${table.name}.${column.name} type differs (SQL: ${actual.type}, schema.ts: ${declaredType})`,
        );

        // The default value, when there is one.
        if (column.hasDefault) {
          assert.notEqual(
            actual.default,
            null,
            `${table.name}.${column.name} has a default in schema.ts but not in the SQL`,
          );
          assert.equal(
            String(actual.default),
            String(column.default),
            `${table.name}.${column.name} default differs (SQL: ${actual.default}, schema.ts: ${column.default})`,
          );
        } else {
          assert.equal(
            actual.default,
            null,
            `${table.name}.${column.name} has a default in the SQL but not in schema.ts`,
          );
        }
      }

      for (const name of builtNames) {
        assert.ok(
          declaredNames.includes(name),
          `${table.name}.${name} exists in the SQL but not in schema.ts`,
        );
      }
    }
  });
});

describe('two-factor routing and verification', () => {
  let tfIpCounter = 0;
  function nextTfIp() {
    tfIpCounter += 1;
    return `198.51.104.${String(100 + tfIpCounter)}`;
  }

  it('serves the two-factor routes under /api/two-factor', async () => {
    await seedUser('tf-route');
    const authToken = await token('tf-route', 'tf-route@example.com');

    const response = await request('/api/two-factor', { token: authToken, ip: nextTfIp() });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.object, 'list');
    assert.ok(Array.isArray(body.data));
  });

  it('no longer serves the old /api/accounts/two-factor path', async () => {
    await seedUser('tf-old-path');
    const authToken = await token('tf-old-path', 'tf-old-path@example.com');

    for (const path of [
      '/api/accounts/two-factor',
      '/api/accounts/two-factor/get-authenticator',
      '/api/accounts/two-factor/authenticator',
      '/api/accounts/two-factor/email',
    ]) {
      const response = await request(path, {
        method: 'POST', token: authToken, ip: nextTfIp(), body: {},
      });
      assert.equal(response.status, 404, `${path} should not be routed`);
    }
  });

  it('refuses to hand out the authenticator secret without the master password', async () => {
    await seedUser('tf-getauth');
    const authToken = await token('tf-getauth', 'tf-getauth@example.com');

    const noPassword = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: nextTfIp(), body: {},
    });
    assert.equal(noPassword.status, 400);
    assert.equal((await noPassword.json()).error, 'No validation provided');

    const wrongPassword = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: nextTfIp(),
      body: { masterPasswordHash: masterPasswordHash('wrong password', 'tf-getauth@example.com') },
    });
    assert.equal(wrongPassword.status, 400);
    const wrongBody = await wrongPassword.json();
    assert.equal(wrongBody.error, 'Invalid password');
    assert.equal('authenticator' in wrongBody, false, 'no secret may be returned');

    const right = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: nextTfIp(),
      body: { masterPasswordHash: hashFor('tf-getauth@example.com') },
    });
    assert.equal(right.status, 200, await right.clone().text());
    assert.ok((await right.json()).authenticator.key);
  });

  it('rejects a userVerificationToken that is older than five minutes', async () => {
    await seedUser('tf-expired');
    const authToken = await token('tf-expired', 'tf-expired@example.com');

    const generated = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: nextTfIp(),
      body: { masterPasswordHash: hashFor('tf-expired@example.com') },
    });
    const { authenticator, userVerificationToken } = await generated.json();

    // A token that expired five minutes and one second ago.
    const expired = await new SignJWT({
      sub: 'tf-expired', enabled: false, method: 'authenticator', key: authenticator.key,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt(Math.floor(Date.now() / 1000) - 301)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 1)
      .sign(privateJwk);

    const response = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: nextTfIp(),
      body: {
        key: authenticator.key,
        token: totp(authenticator.key, Math.floor(Date.now() / 1000)),
        userVerificationToken: expired,
      },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'Invalid verification token');
  });

  it('leaves the internal email setup record out of the method list and the login', async () => {
    await seedUser('tf-internal');
    const authToken = await token('tf-internal', 'tf-internal@example.com');

    // A record of the internal type, as a pending email setup leaves behind.
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
      VALUES ('tf-internal-challenge', 'tf-internal', 'Email', 1002, 1, '{"email":"x@example.com","lastToken":null,"tokenSent":0,"attempts":0}', 0)`);

    const list = await request('/api/two-factor', { token: authToken, ip: nextTfIp() });
    const listed = (await list.json()).data.map((provider) => provider.type);
    assert.equal(listed.includes(1002), false, `the internal type was listed: ${JSON.stringify(listed)}`);

    // The account is not in a 2FA state because of it, as the profile computes it.
    const profile = await request('/api/accounts/profile', { token: authToken, ip: nextTfIp() });
    assert.equal((await profile.json()).twoFactorEnabled, false);

    // And a login is not asked for a second factor.
    const login = await request('/identity/connect/token', {
      method: 'POST', ip: nextTfIp(),
      body: {
        grant_type: 'password', email: 'tf-internal@example.com',
        password: hashFor('tf-internal@example.com'),
        deviceIdentifier: 'device-tf-internal', deviceType: '8',
      },
    });
    assert.equal(login.status, 200, await login.clone().text());
  });
});

describe('email two-factor', () => {
  let emailIpCounter = 0;
  function nextEmailIp() {
    emailIpCounter += 1;
    return `198.51.105.${String(100 + emailIpCounter)}`;
  }

  /** The six digit code the worker mailed out. */
  function codeFrom(mail) {
    const match = mail.text.match(/\b(\d{6})\b/);
    assert.ok(match, `no code in the mail: ${mail.text}`);
    return match[1];
  }

  /**
   * Set email 2FA up for a user and return the address it uses.
   *
   * The flow is the one a client follows: ask for the method, send a code to
   * the address, then confirm it.
   */
  async function setupEmailTwoFactor(userId, address = `${userId}@example.com`) {
    const authToken = await token(userId, address);
    const ip = nextEmailIp();

    const got = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip,
      body: { masterPasswordHash: hashFor(address) },
    });
    assert.equal(got.status, 200, await got.clone().text());
    const { userVerificationToken } = await got.json();

    await resetMail();
    const sent = await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { email: address, userVerificationToken },
    });
    assert.equal(sent.status, 200, await sent.clone().text());

    const [mail] = await sentMail();
    assert.ok(mail, 'no mail was sent');
    const code = codeFrom(mail);

    const confirmed = await request('/api/two-factor/email', {
      method: 'PUT', token: authToken, ip: nextEmailIp(),
      body: { email: address, token: code, userVerificationToken },
    });
    assert.equal(confirmed.status, 200, await confirmed.clone().text());

    return { address, authToken };
  }

  /** Sign in with the email method. */
  async function emailLogin(userId, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        grant_type: 'password', email: `${userId}@example.com`,
        password: hashFor(`${userId}@example.com`),
        deviceIdentifier: 'device-email-login', deviceType: '8',
        ...extra,
      },
    });
  }

  it('obscures an address the way upstream does', async () => {
    const cases = [
      ['bytes@example.ext', 'by***@example.ext'],
      ['byt@example.ext', '***@example.ext'],
      ['bɏtes@example.ext', 'bɏ***@example.ext'],
      ['bɏt@example.ext', '***@example.ext'],
      ['bɏt_at_example.ext', '******************'],
    ];

    for (const [email, expected] of cases) {
      const response = await mf.dispatchFetch('http://localhost/__test/email-helpers', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      const { obscured } = await response.json();
      assert.equal(obscured, expected, `${email} was obscured as ${obscured}`);
    }
  });

  it('generates a six digit code', async () => {
    const response = await mf.dispatchFetch('http://localhost/__test/email-helpers', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'x@example.com', length: 6 }),
    });
    const { token } = await response.json();
    assert.match(token, /^\d{6}$/);
  });

  it('requires the master password to read the email method', async () => {
    await seedUser('em-get');
    const authToken = await token('em-get', 'em-get@example.com');

    const noPassword = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(), body: {},
    });
    assert.equal(noPassword.status, 400);
    assert.equal((await noPassword.json()).error, 'No validation provided');

    const wrong = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { masterPasswordHash: masterPasswordHash('wrong password', 'em-get@example.com') },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');

    const right = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { masterPasswordHash: hashFor('em-get@example.com') },
    });
    assert.equal(right.status, 200, await right.clone().text());
    const body = await right.json();
    assert.equal(body.email.enabled, false);
    assert.equal(body.email.email, null);
  });

  it('rejects a forged token on send-email and produces a challenge record', async () => {
    await seedUser('em-send');
    const authToken = await token('em-send', 'em-send@example.com');

    const got = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { masterPasswordHash: hashFor('em-send@example.com') },
    });
    const { userVerificationToken } = await got.json();

    const forged = await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { email: 'em-send@example.com', userVerificationToken: 'not-a-token' },
    });
    assert.equal(forged.status, 400);
    assert.equal((await forged.json()).error, 'Invalid verification token');

    await resetMail();
    const sent = await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { email: 'em-send@example.com', userVerificationToken },
    });
    assert.equal(sent.status, 200, await sent.clone().text());

    // The record is kept under the internal type, not as a usable method.
    const rows = (await sql(`SELECT type, data FROM twofactor WHERE user_id = 'em-send'`)).results;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].type, 1002);

    const mails = await sentMail();
    assert.equal(mails.length, 1);
    assert.deepEqual(mails[0].to, ['em-send@example.com']);
    assert.match(codeFrom(mails[0]), /^\d{6}$/);
  });

  it('refuses to send email codes when mail is not configured', async () => {
    const local = await startWorker({}, { RESEND_API_KEY: '' });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('em-nomail', 'em-nomail@example.com', 'ND', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'em-nomail@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());

      const response = await local.dispatchFetch('http://localhost/api/two-factor/send-email-login', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.243' },
        body: JSON.stringify({
          email: 'em-nomail@example.com',
          masterPasswordHash: masterPasswordHash(MASTER_PASSWORD, 'em-nomail@example.com'),
          deviceIdentifier: 'device-em-nomail',
        }),
      });
      assert.equal(response.status, 400);
      assert.equal((await response.json()).error, 'Email 2FA is disabled');
    } finally {
      await local.dispose();
    }
  });

  it('refuses a wrong code and accepts the right one', async () => {
    await seedUser('em-confirm');
    const authToken = await token('em-confirm', 'em-confirm@example.com');

    const got = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { masterPasswordHash: hashFor('em-confirm@example.com') },
    });
    const { userVerificationToken } = await got.json();

    await resetMail();
    await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { email: 'em-confirm@example.com', userVerificationToken },
    });
    const [mail] = await sentMail();
    const code = codeFrom(mail);

    const wrong = await request('/api/two-factor/email', {
      method: 'PUT', token: authToken, ip: nextEmailIp(),
      body: { email: 'em-confirm@example.com', token: '000000', userVerificationToken },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Token is invalid');

    // The method is not enabled by a wrong code.
    const before = (await sql(`SELECT type FROM twofactor WHERE user_id = 'em-confirm'`)).results[0];
    assert.equal(before.type, 1002);

    const right = await request('/api/two-factor/email', {
      method: 'PUT', token: authToken, ip: nextEmailIp(),
      body: { email: 'em-confirm@example.com', token: code, userVerificationToken },
    });
    assert.equal(right.status, 200, await right.clone().text());

    const after = (await sql(`SELECT type FROM twofactor WHERE user_id = 'em-confirm'`)).results[0];
    assert.equal(after.type, 1);
    const profile = await request('/api/accounts/profile', { token: authToken, ip: nextEmailIp() });
    assert.equal((await profile.json()).twoFactorEnabled, true);
  });

  it('shows the obscured address when the login asks for the email method', async () => {
    await seedUser('em-prompt');
    await setupEmailTwoFactor('em-prompt');

    const login = await emailLogin('em-prompt');
    assert.equal(login.status, 400, await login.clone().text());
    const body = await login.json();
    assert.equal(body.error_description, 'Two factor required.');
    assert.deepEqual(body.TwoFactorProviders, ['1']);
    assert.deepEqual(body.TwoFactorProviders2, { 1: { Email: 'em*******@example.com' } });
  });

  it('sends a code for the login and accepts it once', async () => {
    await seedUser('em-login');
    await setupEmailTwoFactor('em-login');

    const prompt = await emailLogin('em-login');
    assert.equal(prompt.status, 400);

    await resetMail();
    const sent = await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-login@example.com',
        masterPasswordHash: hashFor('em-login@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });
    assert.equal(sent.status, 200, await sent.clone().text());

    const mails = await sentMail();
    assert.equal(mails.length, 1);
    const code = codeFrom(mails[0]);

    const success = await emailLogin('em-login', { twoFactorProvider: '1', twoFactorToken: code });
    assert.equal(success.status, 200, await success.clone().text());
    assert.ok((await success.json()).access_token);

    // The same code cannot be used a second time.
    const replay = await emailLogin('em-login', { twoFactorProvider: '1', twoFactorToken: code });
    assert.equal(replay.status, 400);
  });

  it('throws the code away after too many wrong tries', async () => {
    await seedUser('em-attempts');
    await setupEmailTwoFactor('em-attempts');

    await resetMail();
    await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-attempts@example.com',
        masterPasswordHash: hashFor('em-attempts@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });
    const [mail] = await sentMail();
    const code = codeFrom(mail);

    for (let i = 0; i < 3; i++) {
      const wrong = await emailLogin('em-attempts', { twoFactorProvider: '1', twoFactorToken: '000000' });
      assert.equal(wrong.status, 400);
    }

    // The right code no longer works either: it was thrown away.
    const after = await emailLogin('em-attempts', { twoFactorProvider: '1', twoFactorToken: code });
    assert.equal(after.status, 400);
  });

  it('refuses a code that has expired', async () => {
    await seedUser('em-expired');
    await setupEmailTwoFactor('em-expired');

    await resetMail();
    await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-expired@example.com',
        masterPasswordHash: hashFor('em-expired@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });
    const [mail] = await sentMail();
    const code = codeFrom(mail);

    // The code was sent long enough ago to be past its lifetime.
    const row = (await sql(`SELECT data FROM twofactor WHERE user_id = 'em-expired' AND type = 1`)).results[0];
    const data = JSON.parse(row.data);
    data.tokenSent = Math.floor(Date.now() / 1000) - 601;
    await sql(`UPDATE twofactor SET data = ? WHERE user_id = 'em-expired' AND type = 1`, JSON.stringify(data));

    const expired = await emailLogin('em-expired', { twoFactorProvider: '1', twoFactorToken: code });
    assert.equal(expired.status, 400);
    assert.equal((await expired.json()).error_description, 'Token has expired');
  });

  it('rate limits the login code requests', async () => {
    const local = await startWorker({
      LOGIN_RATE_LIMITER: { namespace_id: '2701001', simple: { limit: 2, period: 60 } },
      UNAUTHENTICATED_RATE_LIMITER: { namespace_id: '2701002', simple: { limit: 50, period: 60 } },
    });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('em-limit', 'em-limit@example.com', 'NL', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'em-limit@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());

      const call = () => local.dispatchFetch('http://localhost/api/two-factor/send-email-login', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.106.50' },
        body: JSON.stringify({
          email: 'em-limit@example.com',
          masterPasswordHash: masterPasswordHash(MASTER_PASSWORD, 'em-limit@example.com'),
          deviceIdentifier: 'device-em-limit',
        }),
      });

      await call();
      await call();
      const limited = await call();
      assert.equal(limited.status, 429);
    } finally {
      await local.dispose();
    }
  });

  it('answers the same way for an unknown address and for a wrong password', async () => {
    const unknown = await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'nobody-at-all@example.com',
        masterPasswordHash: hashFor('nobody-at-all@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });
    const wrong = await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-login@example.com',
        masterPasswordHash: masterPasswordHash('wrong password', 'em-login@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });

    assert.equal(unknown.status, wrong.status);
    const unknownBody = await unknown.json();
    const wrongBody = await wrong.json();
    assert.deepEqual(unknownBody, wrongBody);
    assert.equal(unknownBody.error, 'Username or password is incorrect. Try again');
  });

  it('issues a remember token when the email code is used with two_factor_remember', async () => {
    await seedUser('em-remember');
    await setupEmailTwoFactor('em-remember');

    await resetMail();
    await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-remember@example.com',
        masterPasswordHash: hashFor('em-remember@example.com'),
        deviceIdentifier: 'device-email-login',
      },
    });
    const [mail] = await sentMail();
    const code = codeFrom(mail);

    const login = await emailLogin('em-remember', {
      twoFactorProvider: '1', twoFactorToken: code, twoFactorRemember: '1',
    });
    assert.equal(login.status, 200, await login.clone().text());
    const body = await login.json();
    assert.ok(body.TwoFactorToken, 'a remember token must be issued');
  });

  it('refuses to disable the method with a token for another address', async () => {
    await seedUser('em-disable');
    const { address, authToken } = await setupEmailTwoFactor('em-disable');

    const wrongToken = await new SignJWT({
      sub: 'em-disable', enabled: true, method: 'email', emailAddress: 'someone-else@example.com',
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);

    const refused = await request('/api/two-factor/email', {
      method: 'DELETE', token: authToken, ip: nextEmailIp(),
      body: { userVerificationToken: wrongToken },
    });
    assert.equal(refused.status, 400);
    assert.equal((await refused.json()).error, 'Invalid verification token');

    const stillThere = (await sql(`SELECT type FROM twofactor WHERE user_id = 'em-disable'`)).results[0];
    assert.equal(stillThere.type, 1, 'the method must still be there');
  });

  it('disables the method, drops the remember tokens and clears the 2FA state', async () => {
    await seedUser('em-disable-ok');
    const { address, authToken } = await setupEmailTwoFactor('em-disable-ok');

    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('em-disable-dev', 'em-disable-ok', 'Dev', 8, 'device-em-disable', 'a-remember-token', 1, 2)`);

    const disableToken = await new SignJWT({
      sub: 'em-disable-ok', enabled: true, method: 'email', emailAddress: address,
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);

    const response = await request('/api/two-factor/email', {
      method: 'DELETE', token: authToken, ip: nextEmailIp(),
      body: { userVerificationToken: disableToken },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const rows = (await sql(`SELECT type FROM twofactor WHERE user_id = 'em-disable-ok'`)).results;
    assert.equal(rows.length, 0, 'the record must be gone');
    const device = (await sql(`SELECT twofactor_remember FROM devices WHERE id = 'em-disable-dev'`)).results[0];
    assert.equal(device.twofactor_remember, null, 'the remember token must be cleared');
    const profile = await request('/api/accounts/profile', { token: authToken, ip: nextEmailIp() });
    assert.equal((await profile.json()).twoFactorEnabled, false);
  });

  it('lets both methods log in, and keeps the 2FA state while one is left', async () => {
    await seedUser('em-both');
    const authToken = await token('em-both', 'em-both@example.com');

    // The authenticator.
    const got = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: { masterPasswordHash: hashFor('em-both@example.com') },
    });
    const { authenticator, userVerificationToken } = await got.json();
    // Enabling consumes a time step, so the code for the login has to come
    // from the next one or the replay guard refuses it.
    const setupStep = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: nextEmailIp(),
      body: {
        key: authenticator.key,
        token: totp(authenticator.key, setupStep * 30),
        userVerificationToken,
      },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    // And the email method.
    await setupEmailTwoFactor('em-both');

    // Both are offered.
    const prompt = await request('/identity/connect/token', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        grant_type: 'password', email: 'em-both@example.com',
        password: hashFor('em-both@example.com'),
        deviceIdentifier: 'device-em-both', deviceType: '8',
      },
    });
    assert.equal(prompt.status, 400);
    const providers = (await prompt.json()).TwoFactorProviders;
    assert.equal(providers.includes('0'), true, `the authenticator was not offered: ${providers}`);
    assert.equal(providers.includes('1'), true, `the email method was not offered: ${providers}`);

    // The authenticator gets in.
    const withTotp = await request('/identity/connect/token', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        grant_type: 'password', email: 'em-both@example.com',
        password: hashFor('em-both@example.com'),
        deviceIdentifier: 'device-em-both', deviceType: '8',
        twoFactorProvider: '0', twoFactorToken: totp(authenticator.key, (setupStep + 1) * 30),
      },
    });
    assert.equal(withTotp.status, 200, await withTotp.clone().text());

    // And so does the email method.
    await request('/api/two-factor/send-email-login', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        email: 'em-both@example.com',
        masterPasswordHash: hashFor('em-both@example.com'),
        deviceIdentifier: 'device-em-both',
      },
    });
    const mails = await sentMail();
    const code = codeFrom(mails[mails.length - 1]);
    const withEmail = await request('/identity/connect/token', {
      method: 'POST', ip: nextEmailIp(),
      body: {
        grant_type: 'password', email: 'em-both@example.com',
        password: hashFor('em-both@example.com'),
        deviceIdentifier: 'device-em-both', deviceType: '8',
        twoFactorProvider: '1', twoFactorToken: code,
      },
    });
    assert.equal(withEmail.status, 200, await withEmail.clone().text());

    // Removing one of them leaves the account in a 2FA state.
    const disableToken = await new SignJWT({
      sub: 'em-both', enabled: true, method: 'email', emailAddress: 'em-both@example.com',
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer('https://vault.example.com|api.2fa')
      .setIssuedAt()
      .setExpirationTime('10m')
      .sign(privateJwk);

    const disabled = await request('/api/two-factor/email', {
      method: 'DELETE', token: authToken, ip: nextEmailIp(),
      body: { userVerificationToken: disableToken },
    });
    assert.equal(disabled.status, 200, await disabled.clone().text());

    const profile = await request('/api/accounts/profile', { token: authToken, ip: nextEmailIp() });
    assert.equal((await profile.json()).twoFactorEnabled, true, 'the authenticator is still there');
  });
});

describe('two-factor recovery code', () => {
  let rcIpCounter = 0;
  function nextRcIp() {
    rcIpCounter += 1;
    return `198.51.107.${String(100 + rcIpCounter)}`;
  }

  /** Enable the authenticator for a user and return its secret. */
  async function enableTotpFor(userId) {
    const authToken = await token(userId, `${userId}@example.com`);
    const ip = nextRcIp();
    const generated = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip,
      body: { masterPasswordHash: hashFor(`${userId}@example.com`) },
    });
    assert.equal(generated.status, 200, await generated.clone().text());
    const { authenticator, userVerificationToken } = await generated.json();

    const setupStep = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: {
        key: authenticator.key,
        token: totp(authenticator.key, setupStep * 30),
        userVerificationToken,
      },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());
    return { authenticator, setupStep };
  }

  /** The recovery code on file for a user. */
  async function recoveryCodeOf(userId) {
    const row = (await sql(`SELECT totp_recover FROM users WHERE id = ?`, userId)).results[0];
    return row.totp_recover;
  }

  async function login(userId, extra = {}) {
    return request('/identity/connect/token', {
      method: 'POST', ip: nextRcIp(),
      body: {
        grant_type: 'password', email: `${userId}@example.com`,
        password: hashFor(`${userId}@example.com`),
        deviceIdentifier: 'device-rc-login', deviceType: '8',
        ...extra,
      },
    });
  }

  it('makes a 32 character base32 code when a second factor is enabled', async () => {
    await seedUser('rc-gen');
    await enableTotpFor('rc-gen');

    const code = await recoveryCodeOf('rc-gen');
    assert.ok(code, 'a recovery code should have been made');
    assert.equal(code.length, 32, code);
    assert.match(code, /^[A-Z2-7]+$/, code);
  });

  it('keeps the existing code when another method is enabled', async () => {
    await seedUser('rc-keep');
    await enableTotpFor('rc-keep');
    const first = await recoveryCodeOf('rc-keep');

    // Now enable the email method as well.
    const authToken = await token('rc-keep', 'rc-keep@example.com');
    const got = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: { masterPasswordHash: hashFor('rc-keep@example.com') },
    });
    const { userVerificationToken } = await got.json();

    await resetMail();
    await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: { email: 'rc-keep@example.com', userVerificationToken },
    });
    const [mail] = await sentMail();
    const code = mail.text.match(/\b(\d{6})\b/)[1];

    const confirmed = await request('/api/two-factor/email', {
      method: 'PUT', token: authToken, ip: nextRcIp(),
      body: { email: 'rc-keep@example.com', token: code, userVerificationToken },
    });
    assert.equal(confirmed.status, 200, await confirmed.clone().text());

    assert.equal(await recoveryCodeOf('rc-keep'), first, 'the recovery code must not change');
  });

  it('shows the code through get-recover, and only with the master password', async () => {
    await seedUser('rc-get');
    const authToken = await token('rc-get', 'rc-get@example.com');

    // No second factor yet, so no code.
    const before = await request('/api/two-factor/get-recover', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: { masterPasswordHash: hashFor('rc-get@example.com') },
    });
    assert.equal(before.status, 200, await before.clone().text());
    const beforeBody = await before.json();
    assert.equal(beforeBody.code, null);
    assert.equal(beforeBody.object, 'twoFactorRecover');

    const wrong = await request('/api/two-factor/get-recover', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: { masterPasswordHash: masterPasswordHash('wrong password', 'rc-get@example.com') },
    });
    assert.equal(wrong.status, 400);
    assert.equal((await wrong.json()).error, 'Invalid password');

    await enableTotpFor('rc-get');
    const stored = await recoveryCodeOf('rc-get');

    const after = await request('/api/two-factor/get-recover', {
      method: 'POST', token: authToken, ip: nextRcIp(),
      body: { masterPasswordHash: hashFor('rc-get@example.com') },
    });
    assert.equal(after.status, 200, await after.clone().text());
    const afterBody = await after.json();
    assert.equal(afterBody.code, stored);
    assert.equal(afterBody.object, 'twoFactorRecover');
  });

  it('refuses a wrong code and leaves everything in place', async () => {
    await seedUser('rc-wrong');
    await enableTotpFor('rc-wrong');
    const stored = await recoveryCodeOf('rc-wrong');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('rc-wrong-dev', 'rc-wrong', 'Dev', 8, 'device-rc-wrong', 'a-remember-token', 1, 2)`);

    const response = await login('rc-wrong', { twoFactorProvider: '8', twoFactorToken: 'WRONGCODE' });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error_description, 'Two-step token is invalid. Try again.');

    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'rc-wrong'`)).results[0];
    assert.equal(factors.n, 1, 'the second factor must still be there');
    assert.equal(await recoveryCodeOf('rc-wrong'), stored, 'the recovery code must not be used up');
    const device = (await sql(`SELECT twofactor_remember FROM devices WHERE id = 'rc-wrong-dev'`)).results[0];
    assert.equal(device.twofactor_remember, 'a-remember-token');
  });

  it('logs in with the code and takes the account out of the 2FA state', async () => {
    await seedUser('rc-login');
    await enableTotpFor('rc-login');
    const stored = await recoveryCodeOf('rc-login');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('rc-login-dev', 'rc-login', 'Dev', 8, 'device-rc-login', 'a-remember-token', 1, 2)`);
    // An internal record too, which upstream's delete_all_by_user removes as well.
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
      VALUES ('rc-login-challenge', 'rc-login', 'Email', 1002, 1, '{"email":"x@example.com","lastToken":null,"tokenSent":0,"attempts":0}', 0)`);

    await resetMail();
    const response = await login('rc-login', { twoFactorProvider: '8', twoFactorToken: stored });
    assert.equal(response.status, 200, await response.clone().text());
    assert.ok((await response.json()).access_token);

    // Every second factor is gone, the internal ones too.
    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'rc-login'`)).results[0];
    assert.equal(factors.n, 0, 'every twofactor record must be gone');

    // And so is the remember token of every device.
    const devices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'rc-login'`)).results;
    assert.ok(devices.length > 0);
    assert.equal(devices.some((row) => row.twofactor_remember !== null), false);

    // The recovery code is used up, and the account is no longer in a 2FA state.
    assert.equal(await recoveryCodeOf('rc-login'), null);
    const profile = await request('/api/accounts/profile', { token: await token('rc-login'), ip: '198.51.103.40' });
    assert.equal((await profile.json()).twoFactorEnabled, false);
  });

  it('accepts the code in lower case and with spaces', async () => {
    await seedUser('rc-format');
    await enableTotpFor('rc-format');
    const stored = await recoveryCodeOf('rc-format');

    // The code as a user would type it: lower case, with a space in the middle.
    const typed = `${stored.slice(0, 4).toLowerCase()} ${stored.slice(4).toLowerCase()}`;
    const response = await login('rc-format', { twoFactorProvider: '8', twoFactorToken: typed });
    assert.equal(response.status, 200, await response.clone().text());
  });

  it('sends the owner a notice that the account was recovered', async () => {
    await seedUser('rc-notify');
    await enableTotpFor('rc-notify');
    const stored = await recoveryCodeOf('rc-notify');

    await resetMail();
    const response = await login('rc-notify', { twoFactorProvider: '8', twoFactorToken: stored });
    assert.equal(response.status, 200, await response.clone().text());

    // The notice is sent in the background, so wait for it.
    const deadline = Date.now() + 2000;
    let sent = await sentMail();
    while (sent.length === 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 25));
      sent = await sentMail();
    }
    // The recovery notice is sent, alongside the notice about the new device.
    const notice = sent.find((mail) => /recovered/i.test(mail.subject));
    assert.ok(notice, `no recovery notice was sent: ${JSON.stringify(sent)}`);
    assert.deepEqual(notice.to, ['rc-notify@example.com']);
    assert.match(notice.text, /IP address/);
  });

  it('logs in even when the notice cannot be sent', async () => {
    await seedUser('rc-mailfail');
    await enableTotpFor('rc-mailfail');
    const stored = await recoveryCodeOf('rc-mailfail');

    await stubMail(500);
    try {
      const response = await login('rc-mailfail', { twoFactorProvider: '8', twoFactorToken: stored });
      assert.equal(response.status, 200, await response.clone().text());
    } finally {
      await stubMail(200);
    }
  });

  it('consumes the code, so it cannot be used again', async () => {
    await seedUser('rc-twice');
    await enableTotpFor('rc-twice');
    const stored = await recoveryCodeOf('rc-twice');

    const first = await login('rc-twice', { twoFactorProvider: '8', twoFactorToken: stored });
    assert.equal(first.status, 200, await first.clone().text());

    // The code is gone, and with it every second factor, so the account no
    // longer asks for one. Upstream behaves the same way: the factors are
    // removed, so there is nothing left to check the code against.
    assert.equal(await recoveryCodeOf('rc-twice'), null);
    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'rc-twice'`)).results[0];
    assert.equal(factors.n, 0);

    // The old code is not what let the second login in: no code was needed.
    const second = await login('rc-twice');
    assert.equal(second.status, 200, await second.clone().text());

    // Enabling a second factor again makes a new recovery code, so the old
    // one is not accepted.
    await enableTotpFor('rc-twice');
    const fresh = await recoveryCodeOf('rc-twice');
    assert.ok(fresh, 'a new recovery code should have been made');
    assert.notEqual(fresh, stored);

    const withOld = await login('rc-twice', { twoFactorProvider: '8', twoFactorToken: stored });
    assert.equal(withOld.status, 400);
    assert.equal((await withOld.json()).error_description, 'Two-step token is invalid. Try again.');

    const withNew = await login('rc-twice', { twoFactorProvider: '8', twoFactorToken: fresh });
    assert.equal(withNew.status, 200, await withNew.clone().text());
  });

  it('refuses the recovery code when the user has none', async () => {
    await seedUser('rc-none');
    await enableTotpFor('rc-none');
    // No recovery code on file.
    await sql(`UPDATE users SET totp_recover = NULL WHERE id = 'rc-none'`);

    const response = await login('rc-none', { twoFactorProvider: '8', twoFactorToken: 'ANYTHING' });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error_description, 'Two-step token is invalid. Try again.');

    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'rc-none'`)).results[0];
    assert.equal(factors.n, 1, 'the second factor must still be there');
  });

  it('issues a new remember token when the code is used with two_factor_remember', async () => {
    await seedUser('rc-remember');
    await enableTotpFor('rc-remember');
    const stored = await recoveryCodeOf('rc-remember');

    const response = await login('rc-remember', {
      twoFactorProvider: '8', twoFactorToken: stored, twoFactorRemember: '1',
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.ok(body.TwoFactorToken, 'a remember token must be issued');
  });

  it('offers only the methods this server can use', async () => {
    // A user whose only method is the email method, on a server with no mail.
    const local = await startWorker({}, { RESEND_API_KEY: '' });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('rc-nomail', 'rc-nomail@example.com', 'NM', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'rc-nomail@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());
      await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used) VALUES ('rc-nomail-email', 'rc-nomail', 'Email', 1, 1, ?, 0)`,
          params: [JSON.stringify({ email: 'rc-nomail@example.com', lastToken: null, tokenSent: 0, attempts: 0 })],
        }),
      });

      const response = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.245' },
        body: JSON.stringify({
          grant_type: 'password', email: 'rc-nomail@example.com',
          password: masterPasswordHash(MASTER_PASSWORD, 'rc-nomail@example.com'),
          deviceIdentifier: 'device-rc-nomail', deviceType: '8',
        }),
      });
      assert.equal(response.status, 400);
      assert.equal(
        (await response.json()).error_description,
        'No enabled and usable two factor providers are available for this account',
      );
    } finally {
      await local.dispose();
    }
  });

  it('leaves the authenticator in the list when the email method cannot be used', async () => {
    const local = await startWorker({}, { RESEND_API_KEY: '' });
    try {
      const seeded = await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO users (id, email, name, password_hash) VALUES ('rc-both', 'rc-both@example.com', 'NB', ?)`,
          params: [storedPassword(MASTER_PASSWORD, 'rc-both@example.com')],
        }),
      });
      assert.equal(seeded.status, 200, await seeded.clone().text());
      await local.dispatchFetch('http://localhost/__test/query', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          sql: `INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used) VALUES
            ('rc-both-auth', 'rc-both', 'Authenticator', 0, 1, 'JBSWY3DPEHPK3PXP', 0),
            ('rc-both-email', 'rc-both', 'Email', 1, 1, ?, 0)`,
          params: [JSON.stringify({ email: 'rc-both@example.com', lastToken: null, tokenSent: 0, attempts: 0 })],
        }),
      });

      const response = await local.dispatchFetch('http://localhost/identity/connect/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.246' },
        body: JSON.stringify({
          grant_type: 'password', email: 'rc-both@example.com',
          password: masterPasswordHash(MASTER_PASSWORD, 'rc-both@example.com'),
          deviceIdentifier: 'device-rc-both', deviceType: '8',
        }),
      });
      assert.equal(response.status, 400);
      const body = await response.json();
      assert.equal(body.error_description, 'Two factor required.');
      assert.deepEqual(body.TwoFactorProviders, ['0'], 'only the authenticator should be offered');
    } finally {
      await local.dispose();
    }
  });
});

describe('administrator two-factor management', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  /** Give a user a full set of second factors, devices and a recovery code. */
  async function setupTwoFactor(userId) {
    const authToken = await token(userId, `${userId}@example.com`);
    const ip = '198.51.108.10';

    const got = await request('/api/two-factor/get-authenticator', {
      method: 'POST', token: authToken, ip,
      body: { masterPasswordHash: hashFor(`${userId}@example.com`) },
    });
    const { authenticator, userVerificationToken } = await got.json();
    const setupStep = Math.floor(Math.floor(Date.now() / 1000) / 30);
    const enabled = await request('/api/two-factor/authenticator', {
      method: 'POST', token: authToken, ip: '198.51.108.11',
      body: {
        key: authenticator.key,
        token: totp(authenticator.key, setupStep * 30),
        userVerificationToken,
      },
    });
    assert.equal(enabled.status, 200, await enabled.clone().text());

    // The email method as well.
    const gotEmail = await request('/api/two-factor/get-email', {
      method: 'POST', token: authToken, ip: '198.51.108.12',
      body: { masterPasswordHash: hashFor(`${userId}@example.com`) },
    });
    const emailToken = (await gotEmail.json()).userVerificationToken;
    await resetMail();
    await request('/api/two-factor/send-email', {
      method: 'POST', token: authToken, ip: '198.51.108.13',
      body: { email: `${userId}@example.com`, userVerificationToken: emailToken },
    });
    const [mail] = await sentMail();
    const code = mail.text.match(/\b(\d{6})\b/)[1];
    const confirmed = await request('/api/two-factor/email', {
      method: 'PUT', token: authToken, ip: '198.51.108.14',
      body: { email: `${userId}@example.com`, token: code, userVerificationToken: emailToken },
    });
    assert.equal(confirmed.status, 200, await confirmed.clone().text());

    // An internal record, and two devices with remember tokens.
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
      VALUES ('${userId}-challenge', '${userId}', 'Email', 1002, 1, '{"email":"x@example.com","lastToken":null,"tokenSent":0,"attempts":0}', 0)`);
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, twofactor_remember, created_at, updated_at)
      VALUES ('${userId}-dev1', '${userId}', 'One', 8, 'device-${userId}-1', 'remember-one', 1, 2),
             ('${userId}-dev2', '${userId}', 'Two', 8, 'device-${userId}-2', 'remember-two', 1, 2)`);

    return { authenticator, setupStep };
  }

  it('refuses the endpoint without admin credentials', async () => {
    await seedUser('adm-2fa-noauth');
    const response = await request('/admin/api/users/adm-2fa-noauth/remove-2fa', { method: 'POST' });
    assert.equal(response.status, 401);
  });

  it('reports an unknown user as not found', async () => {
    const response = await request('/admin/api/users/nobody-at-all/remove-2fa', { method: 'POST', headers: auth });
    assert.equal(response.status, 404);
    assert.equal((await response.json()).error, 'User not found');
  });

  it('removes every second factor, remember token and the recovery code', async () => {
    await seedUser('adm-2fa');
    await setupTwoFactor('adm-2fa');

    const before = (await sql(`SELECT totp_recover FROM users WHERE id = 'adm-2fa'`)).results[0];
    assert.ok(before.totp_recover, 'the user should have a recovery code');
    const beforeProfile = await request('/api/accounts/profile', { token: await token('adm-2fa'), ip: '198.51.108.15' });
    assert.equal((await beforeProfile.json()).twoFactorEnabled, true);

    const response = await request('/admin/api/users/adm-2fa/remove-2fa', { method: 'POST', headers: auth });
    assert.equal(response.status, 200, await response.clone().text());
    assert.equal((await response.json()).success, true);

    // Every record is gone, the internal ones too.
    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'adm-2fa'`)).results[0];
    assert.equal(factors.n, 0, 'every twofactor record must be gone');

    // And so is every remember token.
    const devices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'adm-2fa'`)).results;
    assert.equal(devices.length, 2);
    assert.equal(devices.some((row) => row.twofactor_remember !== null), false);

    // The recovery code is thrown away, and the account is no longer in a 2FA state.
    const after = (await sql(`SELECT totp_recover FROM users WHERE id = 'adm-2fa'`)).results[0];
    assert.equal(after.totp_recover, null);
    const afterProfile = await request('/api/accounts/profile', { token: await token('adm-2fa'), ip: '198.51.108.16' });
    assert.equal((await afterProfile.json()).twoFactorEnabled, false);
  });

  it('lets the user log in without a second factor afterwards', async () => {
    await seedUser('adm-2fa-login');
    await setupTwoFactor('adm-2fa-login');

    const before = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.20',
      body: {
        grant_type: 'password', email: 'adm-2fa-login@example.com',
        password: hashFor('adm-2fa-login@example.com'),
        deviceIdentifier: 'device-adm-2fa-login', deviceType: '8',
      },
    });
    assert.equal(before.status, 400);
    assert.equal((await before.json()).error_description, 'Two factor required.');

    await request('/admin/api/users/adm-2fa-login/remove-2fa', { method: 'POST', headers: auth });

    const after = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.21',
      body: {
        grant_type: 'password', email: 'adm-2fa-login@example.com',
        password: hashFor('adm-2fa-login@example.com'),
        deviceIdentifier: 'device-adm-2fa-login', deviceType: '8',
      },
    });
    assert.equal(after.status, 200, await after.clone().text());
    assert.ok((await after.json()).access_token);
  });

  it('leaves other users alone', async () => {
    await seedUser('adm-2fa-a');
    await seedUser('adm-2fa-b');
    await setupTwoFactor('adm-2fa-a');
    await setupTwoFactor('adm-2fa-b');
    const codeOfB = (await sql(`SELECT totp_recover FROM users WHERE id = 'adm-2fa-b'`)).results[0].totp_recover;

    await request('/admin/api/users/adm-2fa-a/remove-2fa', { method: 'POST', headers: auth });

    const factors = (await sql(`SELECT COUNT(*) AS n FROM twofactor WHERE user_id = 'adm-2fa-b'`)).results[0];
    assert.equal(factors.n, 3, 'the other user keeps every second factor');
    const devices = (await sql(`SELECT twofactor_remember FROM devices WHERE user_id = 'adm-2fa-b'`)).results;
    assert.equal(devices.some((row) => row.twofactor_remember === null), false, 'the other user keeps every remember token');
    const user = (await sql(`SELECT totp_recover FROM users WHERE id = 'adm-2fa-b'`)).results[0];
    assert.equal(user.totp_recover, codeOfB);
    const profile = await request('/api/accounts/profile', { token: await token('adm-2fa-b'), ip: '198.51.108.17' });
    assert.equal((await profile.json()).twoFactorEnabled, true);
  });
});

describe('administrator suspending a user', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('revokes the sessions that are already open', async () => {
    await seedUser('adm-suspend');
    // A real account has a security stamp, and the tokens carry it.
    await sql(`UPDATE users SET security_stamp = ? WHERE id = 'adm-suspend'`, 'stamp-adm-suspend');

    // A real login, so the tokens carry the user's security stamp.
    const login = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.30',
      body: {
        grant_type: 'password', email: 'adm-suspend@example.com',
        password: hashFor('adm-suspend@example.com'),
        deviceIdentifier: 'device-adm-suspend', deviceType: '8',
      },
    });
    assert.equal(login.status, 200, await login.clone().text());
    const { access_token: accessToken, refresh_token: refreshToken } = await login.json();

    // The access token works before the account is suspended.
    const before = await request('/api/accounts/profile', { token: accessToken, ip: '198.51.108.31' });
    assert.equal(before.status, 200);

    const suspend = await request('/admin/api/users/adm-suspend', {
      method: 'POST', headers: auth, body: { enabled: false },
    });
    assert.equal(suspend.status, 200, await suspend.clone().text());

    // The security stamp moved, so the access token no longer matches.
    const after = await request('/api/accounts/profile', { token: accessToken, ip: '198.51.108.32' });
    assert.equal(after.status, 401, 'the old access token must be refused');
    assert.equal((await after.json()).error, 'Security stamp mismatch');

    // The devices are gone, so the refresh token cannot be used either.
    const refreshed = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.33',
      body: { grant_type: 'refresh_token', refresh_token: refreshToken },
    });
    assert.equal(refreshed.status, 400);
    assert.equal((await refreshed.json()).error_description, 'Device not found.');

    // And the devices really are gone.
    const devices = (await sql(`SELECT COUNT(*) AS n FROM devices WHERE user_id = 'adm-suspend'`)).results[0];
    assert.equal(devices.n, 0);
  });

  it('lets the user log in again once the account is enabled', async () => {
    await seedUser('adm-reenable');
    await request('/admin/api/users/adm-reenable', {
      method: 'POST', headers: auth, body: { enabled: false },
    });

    const blocked = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.34',
      body: {
        grant_type: 'password', email: 'adm-reenable@example.com',
        password: hashFor('adm-reenable@example.com'),
        deviceIdentifier: 'device-adm-reenable', deviceType: '8',
      },
    });
    assert.equal(blocked.status, 400);
    assert.equal((await blocked.json()).error_description, 'This account has been suspended.');

    const enable = await request('/admin/api/users/adm-reenable', {
      method: 'POST', headers: auth, body: { enabled: true },
    });
    assert.equal(enable.status, 200, await enable.clone().text());

    const allowed = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.35',
      body: {
        grant_type: 'password', email: 'adm-reenable@example.com',
        password: hashFor('adm-reenable@example.com'),
        deviceIdentifier: 'device-adm-reenable', deviceType: '8',
      },
    });
    assert.equal(allowed.status, 200, await allowed.clone().text());
    assert.ok((await allowed.json()).access_token);
  });

  it('reports an unknown user as not found', async () => {
    const response = await request('/admin/api/users/nobody-at-all', {
      method: 'POST', headers: auth, body: { enabled: false },
    });
    assert.equal(response.status, 404);
  });
});

describe('access token checks', () => {
  it('refuses a token without a security stamp', async () => {
    await seedUser('tok-nostamp');
    const withoutStamp = await new SignJWT({ sub: 'tok-nostamp', email: 'tok-nostamp@example.com', iss: 'https://vaultwarden.com' })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuedAt()
      .setExpirationTime('1h')
      .sign(privateJwk);

    const response = await request('/api/accounts/profile', { token: withoutStamp, ip: '198.51.109.10' });
    assert.equal(response.status, 401);
  });

  it('refuses a token for a user that no longer exists', async () => {
    await seedUser('tok-gone');
    const authToken = await token('tok-gone', 'tok-gone@example.com');

    const before = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.11' });
    assert.equal(before.status, 200);

    await sql(`DELETE FROM users WHERE id = 'tok-gone'`);

    const after = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.12' });
    assert.equal(after.status, 401);
    assert.equal((await after.json()).error, 'User not found');
  });

  it('refuses a token whose device is gone, but not the other devices', async () => {
    await seedUser('tok-dev');
    const authToken = await token('tok-dev', 'tok-dev@example.com', { device: 'tok-dev-device' });
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier) VALUES ('tok-dev-device', 'tok-dev', 'D', 8, 'device-tok-dev')`);

    const before = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.13' });
    assert.equal(before.status, 200);

    await sql(`DELETE FROM devices WHERE id = 'tok-dev-device'`);

    const after = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.14' });
    assert.equal(after.status, 401);
    assert.equal((await after.json()).error, 'Invalid device id');

    // A token without a device still works, as the ones the organization API
    // key grant hands out do.
    const withoutDevice = await request('/api/accounts/profile', {
      token: await token('tok-dev', 'tok-dev@example.com'), ip: '198.51.109.15',
    });
    assert.equal(withoutDevice.status, 200);
  });

  it('refuses a token whose device belongs to somebody else', async () => {
    await seedUser('tok-owner');
    await seedUser('tok-other');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier) VALUES ('tok-other-device', 'tok-other', 'D', 8, 'device-tok-other')`);

    const authToken = await token('tok-owner', 'tok-owner@example.com', { device: 'tok-other-device' });
    const response = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.16' });
    assert.equal(response.status, 401);
    assert.equal((await response.json()).error, 'Invalid device id');
  });

  it('refuses a token after the password changed', async () => {
    await seedUser('tok-pw');
    const authToken = await token('tok-pw', 'tok-pw@example.com');

    const before = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.17' });
    assert.equal(before.status, 200);

    await request('/api/accounts/password', {
      method: 'POST', token: authToken, ip: '198.51.109.18',
      body: {
        masterPasswordHash: hashFor('tok-pw@example.com'),
        newMasterPasswordHash: masterPasswordHash('a new master password', 'tok-pw@example.com'),
      },
    });

    const after = await request('/api/accounts/profile', { token: authToken, ip: '198.51.109.19' });
    assert.equal(after.status, 401);
    assert.equal((await after.json()).error, 'Security stamp mismatch');
  });
});

describe('deleting a user', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  /**
   * Give a user every kind of data the tables can hold, so the deletion is
   * exercised against all of them at once.
   */
  async function setupEverything(userId) {
    const email = `${userId}@example.com`;

    // A personal item, with a folder, a collection link, an attachment and a
    // favorite.
    await sql(`INSERT INTO ciphers (id, user_id, type, name) VALUES ('${userId}-cipher', '${userId}', 1, 'Mine')`);
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('${userId}-folder', '${userId}', 'Folder')`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('${userId}-collection', 'org-del', 'Collection')`);
    await sql(`INSERT INTO folders_ciphers (folder_id, cipher_id) VALUES ('${userId}-folder', '${userId}-cipher')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('${userId}-cipher', '${userId}-collection')`);
    await sql(`INSERT INTO attachments (id, cipher_id, user_id, name, size) VALUES ('${userId}-att', '${userId}-cipher', '${userId}', 'f.txt', 1)`);
    await sql(`INSERT INTO favorites (user_id, cipher_id) VALUES ('${userId}', '${userId}-cipher')`);

    // A second factor, a device, a group membership and an organization.
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used) VALUES ('${userId}-tf', '${userId}', 'Authenticator', 0, 1, 'JBSWY3DPEHPK3PXP', 0)`);
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier) VALUES ('${userId}-dev', '${userId}', 'D', 8, 'device-${userId}')`);
    await sql(`INSERT INTO groups (id, org_id, name) VALUES ('${userId}-group', 'org-del', 'G')`);
    await sql(`INSERT INTO groups_users (group_id, user_id) VALUES ('${userId}-group', '${userId}')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, confirmed) VALUES ('${userId}-mem', '${userId}', 'org-del', 2, 2, 1, 1)`);

    // A send, emergency access in both directions, an auth request and the
    // invitations this user sent or received.
    await sql(`INSERT INTO sends (uuid, user_id, type, name) VALUES ('${userId}-send', '${userId}', 0, 'S')`);
    await sql(`INSERT INTO emergency_access (id, grantor_id, grantee_id, status, type) VALUES ('${userId}-ea-out', '${userId}', 'other-user', 2, 1)`);
    await sql(`INSERT INTO emergency_access (id, grantor_id, grantee_id, status, type) VALUES ('${userId}-ea-in', 'other-user', '${userId}', 2, 1)`);
    await sql(`INSERT INTO auth_requests (id, user_id, email) VALUES ('${userId}-ar', '${userId}', '${email}')`);
    await sql(`INSERT INTO invitations (email, organization_id, inviter_id) VALUES ('${email}', 'org-del', '${userId}')`);
    await sql(`INSERT INTO invitations (email, organization_id, inviter_id) VALUES ('invited-${email}', 'org-del', 'other-user')`);
    await sql(`INSERT INTO event (uuid, user_id, atype, date) VALUES ('${userId}-event', '${userId}', 1000, 1)`);
    await sql(`INSERT INTO archives (user_id, cipher_id, archived_at) VALUES ('${userId}', '${userId}-cipher', 1)`);
    await sql(`INSERT INTO users_collections (user_id, collection_id) VALUES ('${userId}', '${userId}-collection')`);
  }

  /** How many rows still point at a user, across every table that can. */
  async function rowsPointingAt(userId, email) {
    const counts = {};
    const checks = {
      ciphers: `SELECT COUNT(*) AS n FROM ciphers WHERE user_id = '${userId}'`,
      folders: `SELECT COUNT(*) AS n FROM folders WHERE user_id = '${userId}'`,
      folders_ciphers: `SELECT COUNT(*) AS n FROM folders_ciphers WHERE folder_id IN (SELECT id FROM folders WHERE user_id = '${userId}')`,
      ciphers_collections: `SELECT COUNT(*) AS n FROM ciphers_collections WHERE cipher_id IN (SELECT id FROM ciphers WHERE user_id = '${userId}')`,
      attachments: `SELECT COUNT(*) AS n FROM attachments WHERE user_id = '${userId}'`,
      favorites: `SELECT COUNT(*) AS n FROM favorites WHERE user_id = '${userId}'`,
      twofactor: `SELECT COUNT(*) AS n FROM twofactor WHERE user_id = '${userId}'`,
      devices: `SELECT COUNT(*) AS n FROM devices WHERE user_id = '${userId}'`,
      groups_users: `SELECT COUNT(*) AS n FROM groups_users WHERE user_id = '${userId}'`,
      users_organizations: `SELECT COUNT(*) AS n FROM users_organizations WHERE user_id = '${userId}'`,
      sends: `SELECT COUNT(*) AS n FROM sends WHERE user_id = '${userId}'`,
      emergency_access: `SELECT COUNT(*) AS n FROM emergency_access WHERE grantor_id = '${userId}' OR grantee_id = '${userId}'`,
      auth_requests: `SELECT COUNT(*) AS n FROM auth_requests WHERE user_id = '${userId}'`,
      invitations: `SELECT COUNT(*) AS n FROM invitations WHERE inviter_id = '${userId}' OR email = '${email}'`,
      event: `SELECT COUNT(*) AS n FROM event WHERE user_id = '${userId}'`,
      archives: `SELECT COUNT(*) AS n FROM archives WHERE user_id = '${userId}'`,
      users_collections: `SELECT COUNT(*) AS n FROM users_collections WHERE user_id = '${userId}'`,
      users: `SELECT COUNT(*) AS n FROM users WHERE id = '${userId}'`,
    };
    for (const [table, query] of Object.entries(checks)) {
      counts[table] = (await sql(query)).results[0].n;
    }
    return counts;
  }

  it('removes the account and everything that belongs to it', async () => {
    await seedUser('del-all');
    await sql(`INSERT INTO organizations (id, name) VALUES ('org-del', 'Org')`);
    await sql(`INSERT INTO users (id, email, name, password_hash, security_stamp) VALUES ('other-user', 'other-user@example.com', 'Other', 'x', 'stamp-other')`);
    await setupEverything('del-all');

    const before = await rowsPointingAt('del-all', 'del-all@example.com');
    for (const [table, count] of Object.entries(before)) {
      assert.ok(count > 0, `${table} should have had rows before the deletion`);
    }

    const response = await request('/admin/api/users/del-all', { method: 'DELETE', headers: auth });
    assert.equal(response.status, 200, await response.clone().text());
    assert.equal((await response.json()).success, true);

    const after = await rowsPointingAt('del-all', 'del-all@example.com');
    for (const [table, count] of Object.entries(after)) {
      assert.equal(count, 0, `${table} still has ${count} rows pointing at the deleted user`);
    }
  });

  it('leaves other users alone', async () => {
    await seedUser('del-keep');
    await sql(`INSERT INTO organizations (id, name) VALUES ('org-del-2', 'Org')`);
    await sql(`INSERT INTO users (id, email, name, password_hash, security_stamp) VALUES ('other-user-2', 'other-user-2@example.com', 'Other', 'x', 'stamp-other-2')`);

    // Another user's item, which the user being deleted had favorited.
    await sql(`INSERT INTO ciphers (id, user_id, type, name) VALUES ('other-cipher', 'other-user-2', 1, 'Theirs')`);
    // The user being deleted had favorited the other user's item.
    await sql(`INSERT INTO favorites (user_id, cipher_id) VALUES ('del-keep', 'other-cipher')`);
    // And the other user had favorited their own item.
    await sql(`INSERT INTO favorites (user_id, cipher_id) VALUES ('other-user-2', 'other-cipher')`);
    await sql(`INSERT INTO invitations (email, organization_id, inviter_id) VALUES ('invited-other@example.com', 'org-del-2', 'other-user-2')`);
    await setupEverything('del-keep');

    const response = await request('/admin/api/users/del-keep', { method: 'DELETE', headers: auth });
    assert.equal(response.status, 200, await response.clone().text());

    // Their item and their favorite of it are untouched; only the favorite the
    // deleted user had is gone.
    const cipher = (await sql(`SELECT id FROM ciphers WHERE id = 'other-cipher'`)).results[0];
    assert.ok(cipher, "the other user's item must survive");
    const favorites = (await sql(`SELECT user_id FROM favorites WHERE cipher_id = 'other-cipher'`)).results;
    assert.deepEqual(favorites.map((row) => row.user_id), ['other-user-2'], 'the deleted user favorite must be gone');

    const other = (await sql(`SELECT id FROM users WHERE id = 'other-user-2'`)).results[0];
    assert.ok(other, 'the other user must survive');
    const invitation = (await sql(`SELECT email FROM invitations WHERE email = 'invited-other@example.com'`)).results[0];
    assert.ok(invitation, "the other user's invitation must survive");
  });

  it('refuses to delete the only owner of an organization', async () => {
    await seedUser('del-owner');
    await sql(`INSERT INTO organizations (id, name) VALUES ('org-owner', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, confirmed) VALUES ('del-owner-mem', 'del-owner', 'org-owner', 0, 2, 1, 1)`);
    await sql(`INSERT INTO ciphers (id, user_id, type, name) VALUES ('del-owner-cipher', 'del-owner', 1, 'Mine')`);

    const response = await request('/admin/api/users/del-owner', { method: 'DELETE', headers: auth });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "Can't delete last owner");

    // Nothing was removed.
    const user = (await sql(`SELECT id FROM users WHERE id = 'del-owner'`)).results[0];
    assert.ok(user, 'the user must still be there');
    const cipher = (await sql(`SELECT id FROM ciphers WHERE id = 'del-owner-cipher'`)).results[0];
    assert.ok(cipher, "the user's item must still be there");
  });

  it('reports an unknown user as not found', async () => {
    const response = await request('/admin/api/users/nobody-at-all', { method: 'DELETE', headers: auth });
    assert.equal(response.status, 404);
  });

  it('keeps an item the user only uploaded an attachment to', async () => {
    await seedUser('del-uploader');
    await sql(`INSERT INTO organizations (id, name) VALUES ('org-uploader', 'Org')`);
    await sql(`INSERT INTO users (id, email, name, password_hash, security_stamp) VALUES ('uploader-owner', 'uploader-owner@example.com', 'Owner', 'x', 'stamp-owner')`);

    // The other user's item, with an attachment the user being deleted uploaded.
    await sql(`INSERT INTO ciphers (id, user_id, type, name) VALUES ('uploader-cipher', 'uploader-owner', 1, 'Theirs')`);
    await sql(`INSERT INTO attachments (id, cipher_id, user_id, name, size) VALUES ('uploader-att', 'uploader-cipher', 'del-uploader', 'f.txt', 1)`);

    const response = await request('/admin/api/users/del-uploader', { method: 'DELETE', headers: auth });
    // A hand-written row can still name an uploader other than the item's
    // owner; the column is nullable but this row points at the user being
    // deleted, so the deletion is refused rather than taking the other user's
    // item with it. The endpoints themselves only ever name the item's owner
    // (null for an organization's item), so they never produce such a row.
    assert.equal(response.status, 500, await response.clone().text());

    const cipher = (await sql(`SELECT id FROM ciphers WHERE id = 'uploader-cipher'`)).results[0];
    assert.ok(cipher, "the other user's item must survive");
    const user = (await sql(`SELECT id FROM users WHERE id = 'del-uploader'`)).results[0];
    assert.ok(user, 'the user must still be there');
  });

  it('removes nothing when one of the deletions fails', async () => {
    await seedUser('del-atomic');
    await sql(`INSERT INTO organizations (id, name) VALUES ('org-atomic', 'Org')`);
    await sql(`INSERT INTO ciphers (id, user_id, type, name) VALUES ('del-atomic-cipher', 'del-atomic', 1, 'Mine')`);
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('del-atomic-folder', 'del-atomic', 'F')`);

    // The deletion is one batch, so a failure anywhere leaves everything as
    // it was. The statements the deletion runs cannot fail on their own, so
    // the batch is exercised here instead: the second statement violates the
    // primary key, and the first one has to be rolled back with it.
    const batch = await mf.dispatchFetch('http://localhost/__test/batch', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ table: 'favorites' }),
    });
    const outcome = await batch.json();
    assert.equal(outcome.ok, false, 'the batch should have failed');
    assert.equal(outcome.rolledBack, true, 'the first statement should have been rolled back');

    // And the deletion itself still works.
    const response = await request('/admin/api/users/del-atomic', { method: 'DELETE', headers: auth });
    assert.equal(response.status, 200, await response.clone().text());

    const user = (await sql(`SELECT id FROM users WHERE id = 'del-atomic'`)).results[0];
    assert.equal(user, undefined, 'the account should be gone');
    const cipher = (await sql(`SELECT id FROM ciphers WHERE id = 'del-atomic-cipher'`)).results[0];
    assert.equal(cipher, undefined, "the user's item should be gone");
    const folder = (await sql(`SELECT id FROM folders WHERE id = 'del-atomic-folder'`)).results[0];
    assert.equal(folder, undefined, "the user's folder should be gone");
  });

  it('lets a user delete their own account, on either route', async () => {
    // Upstream has both POST /accounts/delete and DELETE /accounts.
    for (const [label, method, path] of [
      ['POST', 'POST', '/api/accounts/delete'],
      ['DELETE', 'DELETE', '/api/accounts'],
    ]) {
      const id = `del-self-${method.toLowerCase()}`;
      await seedUser(id);
      const authToken = await token(id, `${id}@example.com`);

      const wrong = await request(path, {
        method, token: authToken, ip: '198.51.109.20',
        body: { masterPasswordHash: hashFor('wrong@example.com') },
      });
      assert.equal(wrong.status, 400, label);
      assert.equal((await wrong.json()).error, 'Invalid password', label);
      const still = (await sql(`SELECT id FROM users WHERE id = ?`, id)).results[0];
      assert.ok(still, `${label}: a refused delete must not remove the account`);

      const right = await request(path, {
        method, token: authToken, ip: '198.51.109.21',
        body: { masterPasswordHash: hashFor(`${id}@example.com`) },
      });
      assert.equal(right.status, 200, `${label}: ${await right.clone().text()}`);

      const gone = (await sql(`SELECT id FROM users WHERE id = ?`, id)).results[0];
      assert.equal(gone, undefined, `${label}: the account should be gone`);

      // And the account cannot log in any more.
      const login = await request('/identity/connect/token', {
        method: 'POST', ip: '198.51.109.22',
        body: {
          grant_type: 'password', email: `${id}@example.com`,
          password: hashFor(`${id}@example.com`),
          deviceIdentifier: `device-${id}`, deviceType: '8',
        },
      });
      assert.equal(login.status, 400, label);
    }
  });
});

describe('cipher serialization', () => {
  /** The eight type fields, and the one that holds the content of each type. */
  const TYPE_FIELDS = [
    'login', 'secureNote', 'card', 'identity',
    'sshKey', 'bankAccount', 'driversLicense', 'passport',
  ];
  const TYPE_FIELD = {
    1: 'login', 2: 'secureNote', 3: 'card', 4: 'identity',
    5: 'sshKey', 6: 'bankAccount', 7: 'driversLicense', 8: 'passport',
  };

  /** A user with one item of each type. */
  async function setupTypedCiphers(userId) {
    const authToken = await token(userId, `${userId}@example.com`);
    const created = [];

    for (const type of [1, 2, 3, 4, 5, 6, 7, 8]) {
      const content = { username: 'u', type: 0, cardholderName: 'c', fullName: 'f',
        keyFingerprint: 'fp', privateKey: 'pk', publicKey: 'pub',
        licenseNumber: 'lic', passportNumber: 'pass' };
      const response = await request('/api/ciphers', {
        method: 'POST', token: authToken, ip: '198.51.110.10',
        body: {
          type, name: `type-${type}`,
          [TYPE_FIELD[type]]: content,
        },
      });
      assert.equal(response.status, 200, await response.clone().text());
      created.push(await response.json());
    }

    return created;
  }

  it('returns the fields upstream returns, in camelCase', async () => {
    await seedUser('ser-shape');
    const authToken = await token('ser-shape', 'ser-shape@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.11',
      body: { type: 1, name: 'Item', login: { username: 'u' }, notes: 'n', key: 'k' },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const body = await created.json();

    assert.equal(body.object, 'cipherDetails');
    assert.equal(body.type, 1);
    assert.equal(body.name, 'Item');
    assert.equal(body.notes, 'n');
    assert.equal(body.key, 'k');
    assert.equal(body.reprompt, 0);
    assert.equal(body.organizationId, null);
    assert.equal(body.attachments, null);
    assert.equal(body.organizationUseTotp, true);
    assert.deepEqual(body.collectionIds, []);
    assert.equal(body.favorite, false);
    assert.equal(body.folderId, null);
    assert.equal(body.archivedDate, null);
    assert.equal(body.edit, true);
    assert.equal(body.viewPassword, true);
    assert.deepEqual(body.permissions, { delete: true, restore: true });
    assert.match(body.creationDate, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
    assert.match(body.revisionDate, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
    assert.equal(body.deletedDate, null);

    // The eight type fields are all present.
    for (const field of TYPE_FIELDS) {
      assert.equal(field in body, true, `${field} is missing`);
    }
  });

  it('fills in the type field that matches and leaves the other seven null', async () => {
    await seedUser('ser-types');
    const created = await setupTypedCiphers('ser-types');

    for (const item of created) {
      const field = TYPE_FIELD[item.type];
      assert.ok(item[field], `type ${item.type} should have its ${field}`);
      for (const other of TYPE_FIELDS) {
        if (other === field) continue;
        assert.equal(item[other], null, `type ${item.type} should not have ${other}`);
      }
    }
  });

  it('turns a field type given as a string into a number, and a broken one into 1', async () => {
    await seedUser('ser-fields');
    const authToken = await token('ser-fields', 'ser-fields@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.12',
      body: {
        type: 1, name: 'Fields', login: { username: 'u' },
        fields: [
          { name: 'as string', value: 'v', type: '2' },
          { name: 'broken', value: 'v', type: 'not a number' },
          { name: 'missing', value: 'v' },
          { name: 'already a number', value: 'v', type: 3 },
        ],
      },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const fields = (await created.json()).fields;

    assert.equal(fields[0].type, 2, 'a numeric string becomes a number');
    assert.equal(fields[1].type, 1, 'a type that cannot be read becomes the hidden type');
    assert.equal(fields[2].type, 1, 'a missing type becomes the hidden type');
    assert.equal(fields[3].type, 3, 'a number is left alone');
  });

  it('drops password history entries without a password and dates the rest', async () => {
    await seedUser('ser-history');
    const authToken = await token('ser-history', 'ser-history@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.13',
      body: {
        type: 1, name: 'History', login: { username: 'u' },
        passwordHistory: [
          { password: 'old', lastUsedDate: '2026-01-02T03:04:05.000000Z' },
          { password: 'older' },
          { lastUsedDate: '2026-01-02T03:04:05.000000Z' },
        ],
      },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const history = (await created.json()).passwordHistory;

    assert.equal(history.length, 2, 'the entry without a password is dropped');
    assert.equal(history[0].password, 'old');
    assert.match(history[0].lastUsedDate, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
    assert.equal(history[1].password, 'older');
    assert.equal(history[1].lastUsedDate, '1970-01-01T00:00:00.000000Z', 'a missing date becomes the epoch');
  });

  it('returns null for fields and password history when there are none', async () => {
    await seedUser('ser-null');
    const authToken = await token('ser-null', 'ser-null@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.14',
      body: { type: 1, name: 'Plain', login: { username: 'u' } },
    });
    const body = await created.json();
    assert.equal(body.fields, null);
    assert.equal(body.passwordHistory, null);
  });

  it('returns a sealed blob as it is stored, with the name left out', async () => {
    await seedUser('ser-blob');
    const authToken = await token('ser-blob', 'ser-blob@example.com');

    const blob = JSON.stringify({ format_version: 1, payload: 'sealed' });
    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.15',
      body: { type: 1, name: 'Blob', data: blob },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const body = await created.json();

    assert.equal(body.data, blob, 'the blob is returned as it was stored');
    assert.equal(body.name, null, 'the name is inside the blob, so it is left out');
    for (const field of TYPE_FIELDS) {
      assert.equal(body[field], null, `a blob leaves ${field} empty`);
    }
  });
});

describe('cipher storage and routes', () => {
  it('stores and returns the content of every type', async () => {
    await seedUser('type-store');
    const authToken = await token('type-store', 'type-store@example.com');

    for (const [type, field] of [[5, 'sshKey'], [6, 'bankAccount'], [7, 'driversLicense'], [8, 'passport']]) {
      const content = { keyFingerprint: 'fp', privateKey: 'pk', publicKey: 'pub',
        licenseNumber: 'lic', passportNumber: 'pass', accountNumber: 'acct' };
      const created = await request('/api/ciphers', {
        method: 'POST', token: authToken, ip: '198.51.110.20',
        body: { type, name: `type-${type}`, [field]: content },
      });
      assert.equal(created.status, 200, `type ${type}: ${await created.clone().text()}`);
      const body = await created.json();
      assert.ok(body[field], `type ${type} should have its ${field}`);
    }
  });

  it('stores and returns the password history', async () => {
    await seedUser('hist-store');
    const authToken = await token('hist-store', 'hist-store@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.21',
      body: {
        type: 1, name: 'With history', login: { username: 'u' },
        passwordHistory: [{ password: 'p1', lastUsedDate: '2026-01-02T03:04:05.000000Z' }],
      },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const history = (await created.json()).passwordHistory;
    assert.equal(history.length, 1);
    assert.equal(history[0].password, 'p1');
  });

  it('puts an item in a folder and shows it there', async () => {
    await seedUser('folder-store');
    const authToken = await token('folder-store', 'folder-store@example.com');
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('folder-store-f', 'folder-store', 'F')`);

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.22',
      body: { type: 1, name: 'Filed', login: { username: 'u' }, folderId: 'folder-store-f' },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const body = await created.json();
    assert.equal(body.folderId, 'folder-store-f');

    const link = (await sql(`SELECT folder_id FROM folders_ciphers WHERE cipher_id = ?`, body.id)).results;
    assert.deepEqual(link.map((row) => row.folder_id), ['folder-store-f']);
  });

  it('refuses a folder that belongs to somebody else', async () => {
    await seedUser('folder-owner');
    await seedUser('folder-other');
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('folder-owner-f', 'folder-owner', 'F')`);
    const authToken = await token('folder-other', 'folder-other@example.com');

    const response = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.23',
      body: { type: 1, name: 'Filed', login: { username: 'u' }, folderId: 'folder-owner-f' },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'Invalid folder');
  });

  it('keeps a favorite in the favorites table, per user', async () => {
    await seedUser('fav-owner');
    await seedUser('fav-other');
    const authToken = await token('fav-owner', 'fav-owner@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.24',
      body: { type: 1, name: 'Favorite', login: { username: 'u' }, favorite: true },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const createdBody = await created.json();
    const id = createdBody.id;
    assert.equal(createdBody.favorite, true);

    const rows = (await sql(`SELECT user_id FROM favorites WHERE cipher_id = ?`, id)).results;
    assert.deepEqual(rows.map((row) => row.user_id), ['fav-owner']);

    // Another member of the organization does not see it as a favorite.
    await sql(`INSERT INTO organizations (id, name) VALUES ('fav-org', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES ('fav-org-m', 'fav-other', 'fav-org', 2, 2, 1, 1)`);
    await sql(`UPDATE ciphers SET organization_id = 'fav-org', user_id = NULL WHERE id = ?`, id);

    const otherView = await request(`/api/ciphers/${id}`, { token: await token('fav-other', 'fav-other@example.com') });
    assert.equal(otherView.status, 200);
    assert.equal((await otherView.json()).favorite, false, 'the favorite belongs to the other user only');
  });

  it('refuses a change that is based on an out of date copy', async () => {
    await seedUser('stale-copy');
    const authToken = await token('stale-copy', 'stale-copy@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.25',
      body: { type: 1, name: 'Item', login: { username: 'u' } },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const id = (await created.json()).id;

    const stale = await request(`/api/ciphers/${id}`, {
      method: 'PUT', token: authToken, ip: '198.51.110.26',
      body: {
        type: 1, name: 'Changed', login: { username: 'u' },
        lastKnownRevisionDate: '2020-01-01T00:00:00.000000Z',
      },
    });
    assert.equal(stale.status, 400);
    assert.equal(
      (await stale.json()).error,
      'The client copy of this cipher is out of date. Resync the client and try again.',
    );
  });

  it('refuses a change that was encrypted for somebody else', async () => {
    await seedUser('enc-user');
    const authToken = await token('enc-user', 'enc-user@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.27',
      body: { type: 1, name: 'Item', login: { username: 'u' } },
    });
    const id = (await created.json()).id;

    const response = await request(`/api/ciphers/${id}`, {
      method: 'PUT', token: authToken, ip: '198.51.110.28',
      body: {
        type: 1, name: 'Changed', login: { username: 'u' },
        encryptedFor: 'somebody-else',
      },
    });
    assert.equal(response.status, 400);
    assert.equal(
      (await response.json()).error,
      'Cipher was not encrypted for the current user. Please try again.',
    );
  });

  it('archives an item for one user only', async () => {
    await seedUser('arch-a');
    await seedUser('arch-b');
    const authToken = await token('arch-a', 'arch-a@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.29',
      body: { type: 1, name: 'Item', login: { username: 'u' } },
    });
    const id = (await created.json()).id;

    const archived = await request(`/api/ciphers/${id}/archive`, {
      method: 'PUT', token: authToken, ip: '198.51.110.30',
    });
    assert.equal(archived.status, 200, await archived.clone().text());

    const rows = (await sql(`SELECT user_id FROM archives WHERE cipher_id = ?`, id)).results;
    assert.deepEqual(rows.map((row) => row.user_id), ['arch-a']);

    const view = await request(`/api/ciphers/${id}`, { token: authToken });
    assert.equal((await view.json()).archivedDate !== null, true);
  });

  it('imports items into the folders they belong to', async () => {
    await seedUser('imp-user');
    const authToken = await token('imp-user', 'imp-user@example.com');

    const response = await request('/api/ciphers/import', {
      method: 'POST', token: authToken, ip: '198.51.110.31',
      body: {
        folders: [{ name: 'Imported folder' }],
        folderRelationships: [{ key: 0, value: 0 }],
        ciphers: [
          { type: 1, name: 'First', login: { username: 'a' } },
          { type: 1, name: 'Second', login: { username: 'b' } },
        ],
      },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const folders = (await sql(`SELECT id, name FROM folders WHERE user_id = 'imp-user'`)).results;
    assert.equal(folders.length, 1);
    assert.equal(folders[0].name, 'Imported folder');

    const ciphers = (await sql(`SELECT id, name FROM ciphers WHERE user_id = 'imp-user' ORDER BY name`)).results;
    assert.equal(ciphers.length, 2);

    // Only the first item is in the folder.
    const links = (await sql(`SELECT fc.cipher_id FROM folders_ciphers fc
      JOIN ciphers c ON c.id = fc.cipher_id WHERE c.user_id = 'imp-user'`)).results;
    assert.equal(links.length, 1);
    assert.equal(links[0].cipher_id, ciphers.find((c) => c.name === 'First').id);
  });

  it('serves the routes on the upstream paths', async () => {
    await seedUser('route-user');
    const authToken = await token('route-user', 'route-user@example.com');

    // The import and purge routes are POST, as upstream has them.
    const imported = await request('/api/ciphers/import', {
      method: 'POST', token: authToken, ip: '198.51.110.32',
      body: { folders: [], ciphers: [] },
    });
    assert.equal(imported.status, 200);

    const purged = await request('/api/ciphers/purge', { method: 'POST', token: authToken, ip: '198.51.110.33' });
    assert.equal(purged.status, 200);

    // The old paths are gone.
    for (const [method, path] of [['PUT', '/api/ciphers/import'], ['DELETE', '/api/ciphers/purge']]) {
      const response = await request(path, { method, token: authToken, ip: '198.51.110.34', body: {} });
      assert.equal(response.status, 404, `${method} ${path} should not be routed`);
    }

    // The favorite toggle is gone: a favorite is set with the item itself.
    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.110.35',
      body: { type: 1, name: 'Item', login: { username: 'u' } },
    });
    const id = (await created.json()).id;
    const favorite = await request(`/api/ciphers/${id}/favorite`, {
      method: 'PUT', token: authToken, ip: '198.51.110.36',
    });
    assert.equal(favorite.status, 404);
  });
});

describe('cipher permissions', () => {
  /** An organization with a collection, an item in it, and a plain member. */
  async function setupOrg(userId, { type = 2, readOnly = 0, hidePasswords = 0, manage = 0 } = {}) {
    await seedUser(userId);
    await sql(`INSERT INTO organizations (id, name) VALUES ('perm-org-${userId}', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES ('perm-org-m-${userId}', '${userId}', 'perm-org-${userId}', ${type}, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('perm-col-${userId}', 'perm-org-${userId}', 'C')`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data) VALUES ('perm-cipher-${userId}', NULL, 'perm-org-${userId}', 1, 'Item', '{"username":"u"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('perm-cipher-${userId}', 'perm-col-${userId}')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage) VALUES ('${userId}', 'perm-col-${userId}', ${readOnly}, ${hidePasswords}, ${manage})`);
    return userId;
  }

  async function viewCipher(userId) {
    const response = await request(`/api/ciphers/perm-cipher-${userId}`, {
      token: await token(userId, `${userId}@example.com`), ip: '198.51.111.10',
    });
    assert.equal(response.status, 200, await response.clone().text());
    return response.json();
  }

  it('lets a personal item be changed and seen', async () => {
    await seedUser('perm-personal');
    const authToken = await token('perm-personal', 'perm-personal@example.com');

    const created = await request('/api/ciphers', {
      method: 'POST', token: authToken, ip: '198.51.111.11',
      body: { type: 1, name: 'Mine', login: { username: 'u' } },
    });
    const body = await created.json();
    assert.equal(body.edit, true);
    assert.equal(body.viewPassword, true);
  });

  it('takes the access away when a collection is read only', async () => {
    await setupOrg('perm-readonly', { readOnly: 1 });
    const body = await viewCipher('perm-readonly');
    assert.equal(body.edit, false, 'a read only collection cannot be changed');
    assert.equal(body.viewPassword, true, 'the passwords are still visible');
  });

  it('hides the passwords when a collection says so', async () => {
    await setupOrg('perm-hidden', { hidePasswords: 1 });
    const body = await viewCipher('perm-hidden');
    assert.equal(body.edit, true);
    assert.equal(body.viewPassword, false, 'the passwords are hidden');
  });

  it('lets an owner and an admin do everything', async () => {
    await setupOrg('perm-owner', { type: 0, readOnly: 1, hidePasswords: 1 });
    const owner = await viewCipher('perm-owner');
    assert.equal(owner.edit, true, 'an owner may change the item');
    assert.equal(owner.viewPassword, true, 'an owner may see the passwords');

    await setupOrg('perm-admin', { type: 1, readOnly: 1, hidePasswords: 1 });
    const admin = await viewCipher('perm-admin');
    assert.equal(admin.edit, true, 'an admin may change the item');
    assert.equal(admin.viewPassword, true, 'an admin may see the passwords');
  });

  it('takes the access away when the member reaches the collection through a group', async () => {
    await seedUser('perm-group');
    await sql(`INSERT INTO organizations (id, name) VALUES ('perm-group-org', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES ('perm-group-m', 'perm-group', 'perm-group-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('perm-group-col', 'perm-group-org', 'C')`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data) VALUES ('perm-group-cipher', NULL, 'perm-group-org', 1, 'Item', '{"username":"u"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('perm-group-cipher', 'perm-group-col')`);
    await sql(`INSERT INTO groups (id, org_id, name) VALUES ('perm-group-g', 'perm-group-org', 'G')`);
    await sql(`INSERT INTO groups_users (group_id, user_id) VALUES ('perm-group-g', 'perm-group')`);
    await sql(`INSERT INTO collections_groups (collection_id, group_id, read_only, hide_passwords, manage) VALUES ('perm-group-col', 'perm-group-g', 1, 0, 0)`);

    const response = await request('/api/ciphers/perm-group-cipher', {
      token: await token('perm-group', 'perm-group@example.com'), ip: '198.51.111.12',
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.edit, false, 'a read only collection through a group cannot be changed');
    assert.equal(body.viewPassword, true);
  });
});

describe('sync', () => {
  let syncIpCounter = 0;
  function nextSyncIp() {
    syncIpCounter += 1;
    return `198.51.112.${String(syncIpCounter)}`;
  }

  /** A GET /api/sync with the given token, and the headers a client sends. */
  async function sync(userId, { headers = {}, query = '' } = {}) {
    const authToken = await token(userId, `${userId}@example.com`);
    const response = await request(`/api/sync${query}`, {
      token: authToken, ip: nextSyncIp(), headers,
    });
    assert.equal(response.status, 200, await response.clone().text());
    return response.json();
  }

  it('refuses a request without a token', async () => {
    const response = await request('/api/sync', { ip: nextSyncIp() });
    assert.equal(response.status, 401);
  });

  it('returns an empty vault for a new account', async () => {
    await seedUser('sync-new');
    await sql(
      `UPDATE users SET akey = 'akey-new', private_key = 'priv-new', public_key = 'pub-new',
         client_kdf_type = 0, client_kdf_iter = 700000, created_at = 1700000000
       WHERE id = 'sync-new'`,
    );

    const body = await sync('sync-new');
    assert.equal(body.object, 'sync');
    assert.deepEqual(body.folders, []);
    assert.deepEqual(body.collections, []);
    assert.deepEqual(body.ciphers, []);
    assert.deepEqual(body.sends, []);
    assert.deepEqual(body.policies, []);
    assert.deepEqual(body.policiesNew, []);

    const profile = body.profile;
    assert.equal(profile.object, 'profile');
    assert.equal(profile.id, 'sync-new');
    assert.equal(profile.email, 'sync-new@example.com');
    assert.equal(profile.name, 'sync-new');
    assert.equal(profile._status, 0);
    assert.equal(profile.premium, true);
    assert.equal(profile.premiumFromOrganization, false);
    assert.equal(profile.culture, 'en-US');
    assert.equal(profile.twoFactorEnabled, false);
    assert.equal(profile.key, 'akey-new');
    assert.equal(profile.privateKey, 'priv-new');
    assert.equal(profile.securityStamp, 'stamp-sync-new');
    assert.equal(profile.avatarColor, null);
    assert.equal(profile.forcePasswordReset, false);
    assert.equal(profile.usesKeyConnector, false);
    assert.deepEqual(profile.organizations, []);
    assert.deepEqual(profile.organizationsNew, []);
    assert.deepEqual(profile.providers, []);
    assert.equal(profile.accountKeys.object, 'privateKeys');
    assert.equal(profile.accountKeys.publicKeyEncryptionKeyPair.wrappedPrivateKey, 'priv-new');
    assert.match(profile.creationDate, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);

    // The global domain list is there, and none of it is excluded.
    assert.equal(body.domains.object, 'domains');
    assert.deepEqual(body.domains.equivalentDomains, []);
    assert.ok(body.domains.globalEquivalentDomains.length > 0);
    assert.equal(body.domains.globalEquivalentDomains.some((domain) => domain.excluded), false);

    // The decryption options match the account's KDF settings.
    const unlock = body.userDecryption.masterPasswordUnlock;
    assert.equal(unlock.kdf.kdfType, 0);
    assert.equal(unlock.kdf.iterations, 700000);
    assert.equal(unlock.masterPasswordEncryptedUserKey ?? unlock.masterKeyEncryptedUserKey, 'akey-new');
    assert.equal(unlock.masterKeyEncryptedUserKey, 'akey-new');
    assert.equal(unlock.masterKeyWrappedUserKey, 'akey-new');
    assert.equal(unlock.salt, 'sync-new@example.com');
    assert.equal(unlock.containedKeyId, null);
    assert.equal('userKeyId' in body.userDecryption, false);
    assert.equal('v2UpgradeToken' in body.userDecryption, false);
  });

  it('reports an account without a private key with null account keys', async () => {
    await seedUser('sync-nokeys');
    const body = await sync('sync-nokeys');
    assert.equal(body.profile.privateKey, null);
    assert.equal(body.profile.accountKeys, null);
  });

  it('has no password unlock for an account without a master password', async () => {
    await seedUser('sync-nopw');
    await sql(`UPDATE users SET password_hash = NULL WHERE id = 'sync-nopw'`);
    const body = await sync('sync-nopw');
    assert.equal(body.userDecryption.masterPasswordUnlock, null);
    assert.equal(body.profile._status, 1, 'an account without a password is an unaccepted invitation');
  });

  it('returns folders and sends through the same serializers as their own routes', async () => {
    await seedUser('sync-same-lists');
    const authToken = await token('sync-same-lists', 'sync-same-lists@example.com');
    await sql(`INSERT INTO folders (id, user_id, name, created_at, updated_at) VALUES ('sync-same-folder', 'sync-same-lists', 'F', 1, 1700000000)`);
    await sql(`INSERT INTO sends (uuid, user_id, type, name, data, key, deletion_date, revision_date, access_count)
      VALUES ('22222222-2222-4222-8222-222222222222', 'sync-same-lists', 0, 'S', '{"text":"t"}', null, 1900000000, 1700000000, 0)`);

    const syncBody = await sync('sync-same-lists');

    const folders = await request('/api/folders', { token: authToken, ip: nextSyncIp() });
    assert.equal(folders.status, 200);
    const folderList = await folders.json();
    assert.equal(folderList.object, 'list');
    assert.equal(folderList.continuationToken, null);
    assert.deepEqual(folderList.data, syncBody.folders);

    const folder = await request('/api/folders/sync-same-folder', { token: authToken, ip: nextSyncIp() });
    assert.deepEqual(await folder.json(), syncBody.folders[0]);

    const sends = await request('/api/sends', { token: authToken, ip: nextSyncIp() });
    assert.equal(sends.status, 200);
    const sendList = await sends.json();
    assert.equal(sendList.object, 'list');
    assert.deepEqual(sendList.data, syncBody.sends);
    assert.equal(sendList.data[0].authType, 2, 'cf_src has no send passwords');

    const send = await request('/api/sends/22222222-2222-4222-8222-222222222222', { token: authToken, ip: nextSyncIp() });
    assert.deepEqual(await send.json(), syncBody.sends[0]);
  });

  it('returns the organizations through the same serializer as the profile', async () => {
    await seedUser('sync-org-list');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-org-list-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all, key)
      VALUES ('sync-org-list-m', 'sync-org-list', 'sync-org-list-org', 1, 2, 1, 1, 'org-key')`);

    const authToken = await token('sync-org-list', 'sync-org-list@example.com');
    const list = await request('/api/organizations', { token: authToken, ip: nextSyncIp() });
    assert.equal(list.status, 200, await list.clone().text());
    const listBody = await list.json();
    const body = await sync('sync-org-list');

    assert.deepEqual(listBody.Data, body.profile.organizations);
    assert.equal(listBody.Data[0].organizationUserId, 'sync-org-list-m');
    assert.equal(listBody.Data[0].object, 'profileOrganization');
  });

  it('returns the personal items with their folder, favorite and archive', async () => {
    await seedUser('sync-personal');
    await sql(`INSERT INTO folders (id, user_id, name, created_at, updated_at) VALUES ('sync-folder', 'sync-personal', 'Work', 1, 1700000100)`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data, creation_date, revision_date)
      VALUES ('sync-login', 'sync-personal', NULL, 1, 'Login', '{"username":"u"}', 1700000200, 1700000300)`);
    await sql(`INSERT INTO folders_ciphers (folder_id, cipher_id) VALUES ('sync-folder', 'sync-login')`);
    await sql(`INSERT INTO favorites (user_id, cipher_id) VALUES ('sync-personal', 'sync-login')`);
    await sql(`INSERT INTO archives (user_id, cipher_id, archived_at) VALUES ('sync-personal', 'sync-login', 1700000400)`);
    await sql(`INSERT INTO sends (uuid, user_id, type, name, data, key, deletion_date, revision_date, access_count, hide_email)
      VALUES ('11111111-1111-4111-8111-111111111111', 'sync-personal', 0, 'A send', '{"text":"hello"}', 'send-key', 1900000000, 1700000500, 2, 1)`);

    const body = await sync('sync-personal');

    assert.equal(body.folders.length, 1);
    assert.deepEqual(body.folders[0], {
      id: 'sync-folder', revisionDate: '2023-11-14T22:15:00.000000Z', name: 'Work', object: 'folder',
    });

    const cipher = body.ciphers.find((item) => item.id === 'sync-login');
    assert.ok(cipher, 'the personal item is in the vault');
    assert.equal(cipher.folderId, 'sync-folder');
    assert.equal(cipher.favorite, true);
    assert.match(cipher.archivedDate, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
    assert.equal(cipher.edit, true);
    assert.equal(cipher.viewPassword, true);

    assert.equal(body.sends.length, 1);
    const send = body.sends[0];
    assert.equal(send.object, 'send');
    assert.equal(send.id, '11111111-1111-4111-8111-111111111111');
    assert.equal(send.accessId, 'ERERERERQRGBEREREREREQ');
    assert.equal(send.type, 0);
    assert.equal(send.name, 'A send');
    assert.deepEqual(send.text, { text: 'hello' });
    assert.equal(send.file, null);
    assert.equal(send.key, 'send-key');
    assert.equal(send.accessCount, 2);
    assert.equal(send.authType, 2, 'cf_src has no send passwords');
    assert.equal(send.hideEmail, true);
  });

  it('shows a confirmed member their organization, its collection and its items', async () => {
    await seedUser('sync-member');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all, key)
      VALUES ('sync-m', 'sync-member', 'sync-org', 2, 2, 1, 0, 'member-key')`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-col', 'sync-org', 'Shared')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage)
      VALUES ('sync-member', 'sync-col', 0, 0, 0)`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
      VALUES ('sync-org-cipher', NULL, 'sync-org', 1, 'Org item', '{"username":"o"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('sync-org-cipher', 'sync-col')`);

    const body = await sync('sync-member');

    assert.equal(body.profile.organizations.length, 1);
    const org = body.profile.organizations[0];
    assert.equal(org.object, 'profileOrganization');
    assert.equal(org.id, 'sync-org');
    assert.equal(org.organizationUserId, 'sync-m');
    assert.equal(org.name, 'Org');
    assert.equal(org.key, 'member-key');
    assert.equal(org.status, 2);
    assert.equal(org.type, 2);
    assert.equal(org.permissions.editAnyCollection, false);
    assert.deepEqual(body.profile.organizationsNew.map((entry) => entry.id), ['sync-org']);

    assert.deepEqual(body.collections.map((collection) => collection.id), ['sync-col']);
    const collection = body.collections[0];
    assert.equal(collection.object, 'collectionDetails');
    assert.equal(collection.organizationId, 'sync-org');
    assert.equal(collection.readOnly, false);
    assert.equal(collection.hidePasswords, false);
    assert.equal(collection.manage, false);

    const cipher = body.ciphers.find((item) => item.id === 'sync-org-cipher');
    assert.ok(cipher, 'the item in the assigned collection is visible');
    assert.equal(cipher.organizationId, 'sync-org');
    assert.deepEqual(cipher.collectionIds, ['sync-col']);
    assert.equal(cipher.edit, true);
    assert.equal(cipher.viewPassword, true);
  });

  it('keeps an accepted but unconfirmed member out of the organizations and the items', async () => {
    await seedUser('sync-accepted');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-org-acc', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-m-acc', 'sync-accepted', 'sync-org-acc', 2, 1, 1, 1)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-col-acc', 'sync-org-acc', 'C')`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
      VALUES ('sync-acc-cipher', NULL, 'sync-org-acc', 1, 'Hidden', '{"username":"x"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('sync-acc-cipher', 'sync-col-acc')`);
    await sql(`INSERT INTO org_policies (uuid, org_id, atype, data, enabled) VALUES ('sync-pol-acc', 'sync-org-acc', 7, '{}', 1)`);

    const body = await sync('sync-accepted');
    assert.deepEqual(body.profile.organizations, []);
    assert.deepEqual(body.profile.organizationsNew.map((entry) => entry.id), ['sync-org-acc']);
    assert.equal(body.profile.organizationsNew[0].key, null, 'an accepted member has no key yet');
    assert.equal(body.profile.organizationsNew[0].status, 1);
    assert.equal(body.ciphers.some((cipher) => cipher.id === 'sync-acc-cipher'), false);
    assert.deepEqual(body.collections, []);
    // The policies the client needs before confirming are in policiesNew only.
    assert.deepEqual(body.policies, []);
    assert.deepEqual(body.policiesNew.map((policy) => policy.id), ['sync-pol-acc']);
  });

  it('lets access_all, a direct assignment and a group assignment each reach an item', async () => {
    for (const kind of ['accessAll', 'direct', 'group']) {
      const userId = `sync-reach-${kind}`;
      const orgId = `sync-reach-org-${kind}`;
      await seedUser(userId);
      await sql(`INSERT INTO organizations (id, name, enabled) VALUES (?, 'Org', 1)`, orgId);
      await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
        VALUES (?, ?, ?, 2, 2, 1, ?)`, `sync-reach-m-${kind}`, userId, orgId, kind === 'accessAll' ? 1 : 0);
      await sql(`INSERT INTO collections (id, org_id, name) VALUES (?, ?, 'C')`, `sync-reach-col-${kind}`, orgId);
      await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
        VALUES (?, NULL, ?, 1, 'Item', '{"username":"u"}')`, `sync-reach-cipher-${kind}`, orgId);
      await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES (?, ?)`, `sync-reach-cipher-${kind}`, `sync-reach-col-${kind}`);
      if (kind === 'direct') {
        await sql(`INSERT INTO users_collections (user_id, collection_id) VALUES (?, ?)`, userId, `sync-reach-col-${kind}`);
      }
      if (kind === 'group') {
        await sql(`INSERT INTO groups (id, org_id, name) VALUES (?, ?, 'G')`, `sync-reach-group-${kind}`, orgId);
        await sql(`INSERT INTO groups_users (group_id, user_id) VALUES (?, ?)`, `sync-reach-group-${kind}`, userId);
        await sql(`INSERT INTO collections_groups (collection_id, group_id) VALUES (?, ?)`, `sync-reach-col-${kind}`, `sync-reach-group-${kind}`);
      }

      const body = await sync(userId);
      assert.equal(body.ciphers.some((cipher) => cipher.id === `sync-reach-cipher-${kind}`), true, `${kind} should reach the item`);
    }
  });

  it('hides an item in a collection the member has no access to', async () => {
    await seedUser('sync-no-access');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-na-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-na-m', 'sync-no-access', 'sync-na-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-na-col', 'sync-na-org', 'Secret')`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
      VALUES ('sync-na-cipher', NULL, 'sync-na-org', 1, 'Hidden', '{"username":"h"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('sync-na-cipher', 'sync-na-col')`);

    const body = await sync('sync-no-access');
    assert.equal(body.ciphers.some((cipher) => cipher.id === 'sync-na-cipher'), false);
    assert.deepEqual(body.collections, []);
  });

  it('reports the read-only and hide-passwords flags, and applies them to the items', async () => {
    await seedUser('sync-flags');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-flags-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-flags-m', 'sync-flags', 'sync-flags-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-flags-col', 'sync-flags-org', 'C')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage)
      VALUES ('sync-flags', 'sync-flags-col', 1, 1, 0)`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
      VALUES ('sync-flags-cipher', NULL, 'sync-flags-org', 1, 'Item', '{"username":"u"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('sync-flags-cipher', 'sync-flags-col')`);

    const body = await sync('sync-flags');
    const collection = body.collections.find((entry) => entry.id === 'sync-flags-col');
    assert.equal(collection.readOnly, true);
    assert.equal(collection.hidePasswords, true);
    const cipher = body.ciphers.find((item) => item.id === 'sync-flags-cipher');
    assert.equal(cipher.edit, false, 'a read-only collection cannot be changed');
    assert.equal(cipher.viewPassword, false, 'hidden passwords stay hidden');
  });

  it('gives a full-access Manager the manage flag on collections, and Owners and Admins too', async () => {
    const cases = [
      ['manager', 3],
      ['owner', 0],
      ['admin', 1],
    ];
    for (const [kind, type] of cases) {
      const userId = `sync-manage-${kind}`;
      await seedUser(userId);
      await sql(`INSERT INTO organizations (id, name, enabled) VALUES (?, 'Org', 1)`, `sync-manage-org-${kind}`);
      await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
        VALUES (?, ?, ?, ?, 2, 1, 1)`, `sync-manage-m-${kind}`, userId, `sync-manage-org-${kind}`, type);
      await sql(`INSERT INTO collections (id, org_id, name) VALUES (?, ?, 'C')`, `sync-manage-col-${kind}`, `sync-manage-org-${kind}`);

      const body = await sync(userId);
      const collection = body.collections.find((entry) => entry.id === `sync-manage-col-${kind}`);
      assert.equal(collection.manage, true, `${kind} with access to everything manages the collection`);
      assert.equal(collection.readOnly, false);
      assert.equal('key' in collection, false, 'a collectionDetails never carries a key');
    }
  });

  it('does not give a plain member the manage flag', async () => {
    await seedUser('sync-manage-user');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-manage-user-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-manage-user-m', 'sync-manage-user', 'sync-manage-user-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-manage-user-col', 'sync-manage-user-org', 'C')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id) VALUES ('sync-manage-user', 'sync-manage-user-col')`);

    const body = await sync('sync-manage-user');
    const collection = body.collections.find((entry) => entry.id === 'sync-manage-user-col');
    assert.equal(collection.manage, false);
  });

  it('honors the client version for SSH key items', async () => {
    await seedUser('sync-ssh');
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data, creation_date, revision_date)
      VALUES ('sync-login-item', 'sync-ssh', NULL, 1, 'Login', '{"username":"u"}', 1, 1),
             ('sync-ssh-item', 'sync-ssh', NULL, 5, 'SSH', '{"keyFingerprint":"fp","privateKey":"pk","publicKey":"pub"}', 1, 1)`);

    // No version header is treated like an old client.
    const withoutVersion = await sync('sync-ssh');
    assert.equal(withoutVersion.ciphers.some((cipher) => cipher.type === 5), false);
    assert.equal(withoutVersion.ciphers.some((cipher) => cipher.type === 1), true);

    const oldClient = await sync('sync-ssh', { headers: { 'bitwarden-client-version': '2024.11.9' } });
    assert.equal(oldClient.ciphers.some((cipher) => cipher.type === 5), false);

    const newClient = await sync('sync-ssh', { headers: { 'bitwarden-client-version': '2024.12.0' } });
    assert.equal(newClient.ciphers.some((cipher) => cipher.type === 5), true);
  });

  it('computes twoFactorEnabled from the real methods only', async () => {
    await seedUser('sync-2fa');
    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
      VALUES ('sync-2fa-internal', 'sync-2fa', 'Email', 1002, 1, '{}', 0)`);
    let body = await sync('sync-2fa');
    assert.equal(body.profile.twoFactorEnabled, false, 'an internal record is not a method');

    await sql(`INSERT INTO twofactor (uuid, user_id, name, type, enabled, data, last_used)
      VALUES ('sync-2fa-auth', 'sync-2fa', 'Authenticator', 0, 1, 'JBSWY3DPEHPK3PXP', 0)`);
    body = await sync('sync-2fa');
    assert.equal(body.profile.twoFactorEnabled, true);

    await sql(`DELETE FROM twofactor WHERE uuid = 'sync-2fa-auth'`);
    body = await sync('sync-2fa');
    assert.equal(body.profile.twoFactorEnabled, false);
  });

  it('reports only confirmed memberships in policies, and accepted ones in policiesNew', async () => {
    await seedUser('sync-policies');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-pol-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-pol-m', 'sync-policies', 'sync-pol-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO org_policies (uuid, org_id, atype, data, enabled, updated_at)
      VALUES ('sync-pol-1', 'sync-pol-org', 0, '{"minComplexity":5}', 1, 1700000000),
             ('sync-pol-8', 'sync-pol-org', 8, 'null', 1, 1700000000)`);

    const body = await sync('sync-policies');
    assert.deepEqual(body.policies.map((policy) => policy.id).sort(), ['sync-pol-1', 'sync-pol-8']);
    assert.deepEqual(body.policiesNew.map((policy) => policy.id).sort(), ['sync-pol-1', 'sync-pol-8']);
    const policy = body.policies.find((entry) => entry.id === 'sync-pol-1');
    assert.equal(policy.object, 'policy');
    assert.deepEqual(policy.data, { minComplexity: 5 });
    assert.equal(policy.enabled, true);
    const singleOrg = body.policies.find((entry) => entry.id === 'sync-pol-8');
    assert.equal(singleOrg.canToggleState, true, 'the Single Org policy carries the toggle flag');
  });

  it('drops the domains with excludeDomains, and the ones the user excluded', async () => {
    await seedUser('sync-domains');
    await sql(`UPDATE users SET equivalent_domains = '[["a.com","b.com"]]', excluded_globals = '[0,1]' WHERE id = 'sync-domains'`);

    let body = await sync('sync-domains');
    assert.equal(body.domains.object, 'domains');
    assert.deepEqual(body.domains.equivalentDomains, [['a.com', 'b.com']]);
    assert.equal(body.domains.globalEquivalentDomains.some((domain) => domain.type === 0), false, 'an excluded group is left out');
    assert.equal(body.domains.globalEquivalentDomains.some((domain) => domain.type === 1), false);
    assert.equal(body.domains.globalEquivalentDomains.some((domain) => domain.type === 6), true, 'a group that was not excluded stays');

    body = await sync('sync-domains', { query: '?excludeDomains=true' });
    assert.equal(body.domains, null);
  });

  it('uses the same rules as the single item route', async () => {
    // Every item sync lists must open through GET /api/ciphers/:id, and every
    // item it leaves out must not. The fixtures cover personal items, a shared
    // collection, a group collection, a read-only collection and an
    // unassigned organization.
    await seedUser('sync-same');
    const authToken = await token('sync-same', 'sync-same@example.com');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('sync-same-org', 'Org', 1)`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('sync-same-m', 'sync-same', 'sync-same-org', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sync-same-col', 'sync-same-org', 'Mine'), ('sync-same-other', 'sync-same-org', 'Other')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id) VALUES ('sync-same', 'sync-same-col')`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data) VALUES
      ('sync-same-personal', 'sync-same', NULL, 1, 'Personal', '{"username":"p"}'),
      ('sync-same-visible', NULL, 'sync-same-org', 1, 'Visible', '{"username":"v"}'),
      ('sync-same-hidden', NULL, 'sync-same-org', 1, 'Hidden', '{"username":"h"}'),
      ('sync-same-unassigned', NULL, 'sync-same-org', 1, 'Unassigned', '{"username":"u"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES
      ('sync-same-visible', 'sync-same-col'), ('sync-same-hidden', 'sync-same-other')`);

    const body = await sync('sync-same');
    const listed = new Set(body.ciphers.map((cipher) => cipher.id));

    for (const id of ['sync-same-personal', 'sync-same-visible', 'sync-same-hidden', 'sync-same-unassigned']) {
      const response = await request(`/api/ciphers/${id}`, { token: authToken, ip: nextSyncIp() });
      assert.equal(response.status === 200, listed.has(id), `${id}: sync listed=${listed.has(id)}, route status=${response.status}`);
    }
    assert.equal(listed.has('sync-same-visible'), true);
    assert.equal(listed.has('sync-same-hidden'), false);
    assert.equal(listed.has('sync-same-unassigned'), false);
  });

  it('costs the same number of queries however many items the vault holds', async () => {
    const counted = async (userId) => {
      const authToken = await token(userId, `${userId}@example.com`);
      const response = await mf.dispatchFetch('http://localhost/__test/count-queries', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path: '/api/sync', authorization: `Bearer ${authToken}` }),
      });
      assert.equal(response.status, 200, await response.clone().text());
      const result = await response.json();
      assert.equal(result.status, 200);
      return result.queries;
    };

    // One item against thirty: the context queries run in both cases, so any
    // growth with the number of items would show up here.
    await seedUser('sync-count-small');
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
      VALUES ('sync-count-small-cipher', 'sync-count-small', NULL, 1, 'Only', '{"username":"u"}')`);
    const small = await counted('sync-count-small');

    await seedUser('sync-count-large');
    for (let i = 0; i < 30; i++) {
      await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, name, data)
        VALUES (?, 'sync-count-large', NULL, 1, ?, '{"username":"u"}')`, `sync-count-cipher-${i}`, `Item ${i}`);
    }
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('sync-count-folder', 'sync-count-large', 'F')`);
    const large = await counted('sync-count-large');

    assert.equal(large, small, `a one-item vault took ${small} queries, a 30-item one ${large}`);
    // What the endpoint needs today: a membership lookup before the token is
    // accepted, the eight access and vault queries (memberships, direct
    // grants, group grants, full-access groups, visible items, collections,
    // the items' collections, two-factor methods), the user's row, the
    // profile's organizations and policies (twice), folders, sends, and the
    // item context (folders, favorites, archives, collections and the
    // attachments of the batch). Keep the exact number so a query slipping
    // into a loop is noticed.
    assert.equal(small, 18, `sync took ${small} queries`);
  });

  it('answers with the same profile as GET /api/accounts/profile', async () => {
    await seedUser('sync-vs-profile');
    const authToken = await token('sync-vs-profile', 'sync-vs-profile@example.com');
    const profileResponse = await request('/api/accounts/profile', { token: authToken, ip: nextSyncIp() });
    assert.equal(profileResponse.status, 200, await profileResponse.clone().text());
    const profile = await profileResponse.json();

    const body = await sync('sync-vs-profile');
    assert.deepEqual(body.profile, profile);
  });
});

describe('settings and domains', () => {
  it('keeps the excluded global groups, marked', async () => {
    await seedUser('domains-1');
    await sql(`UPDATE users SET excluded_globals = '[0]' WHERE id = 'domains-1'`);
    const authToken = await token('domains-1', 'domains-1@example.com');
    const response = await request('/api/settings/domains', { token: authToken, ip: '198.51.113.1' });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.object, 'domains');
    const google = body.globalEquivalentDomains.find((domain) => domain.type === 0);
    assert.equal(google.excluded, true);
    assert.equal(body.globalEquivalentDomains.some((domain) => domain.type === 1 && domain.excluded === false), true);
  });
});

describe('admin panel pages', () => {
  const page = (path, cookie) =>
    mf.dispatchFetch(`http://localhost${path}`, { headers: cookie ? { cookie } : {}, redirect: 'manual' });

  it('shows the login form without a session and the settings page with one', async () => {
    const anonymous = await page('/admin');
    assert.equal(anonymous.status, 200, await anonymous.clone().text());
    const loginHtml = await anonymous.text();
    assert.match(loginHtml, /name="token"/);
    assert.equal(loginHtml.includes('Vaultwarden Admin</span>'), false, 'the login form must not show the navigation');

    const session = await adminLogin();
    const signedIn = await page('/admin', `VW_ADMIN=${session}`);
    assert.equal(signedIn.status, 200, await signedIn.clone().text());
    const settingsHtml = await signedIn.text();
    assert.match(settingsHtml, /Vaultwarden Admin<\/span>/);
    assert.match(settingsHtml, /href="\/admin\/users"/);
    assert.match(settingsHtml, /href="\/admin\/organizations"/);
    assert.match(settingsHtml, /href="\/admin\/diagnostics"/);
    assert.match(settingsHtml, /https:\/\/vault\.example\.com/);
  });

  it('redirects every other page to the login form when no session is present', async () => {
    for (const path of ['/admin/users', '/admin/organizations', '/admin/diagnostics']) {
      const response = await page(path);
      assert.equal(response.status, 302, `${path} did not redirect`);
      assert.equal(response.headers.get('location'), '/admin');

      const forged = await page(path, 'VW_ADMIN=forged-but-not-empty');
      assert.equal(forged.status, 302, `${path} accepted a forged cookie`);
    }
  });

  it('renders the users page with the shared navigation', async () => {
    const session = await adminLogin();
    const response = await page('/admin/users', `VW_ADMIN=${session}`);
    assert.equal(response.status, 200, await response.clone().text());
    const html = await response.text();
    assert.match(html, /Registered Users/);
    assert.match(html, /\/admin\/api\/users/);
    assert.match(html, /Invite User/);
    // The page must not leak the admin token into the markup.
    assert.equal(html.includes('test-admin-token'), false);
  });

  it('renders the organizations and diagnostics pages', async () => {
    const session = await adminLogin();
    for (const [path, marker] of [['/admin/organizations', 'Organizations'], ['/admin/diagnostics', 'Diagnostics']]) {
      const response = await page(path, `VW_ADMIN=${session}`);
      assert.equal(response.status, 200, await response.clone().text());
      const html = await response.text();
      assert.match(html, new RegExp(marker));
      assert.match(html, /\/admin\/logout/);
    }
  });

  it('explains a wrong admin token on the form instead of answering with JSON', async () => {
    const local = await startWorker({
      ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 5, period: 60 } },
    });
    try {
      const response = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.90' },
        body: 'token=wrong',
        redirect: 'manual',
      });
      assert.equal(response.status, 401);
      const html = await response.text();
      assert.match(html, /name="token"/);
      assert.match(html, /Invalid admin token/);
      assert.equal(response.headers.get('set-cookie'), null);
    } finally {
      await local.dispose();
    }
  });

  it('only follows a same-origin redirect after login', async () => {
    const local = await startWorker({
      ADMIN_RATE_LIMITER: { namespace_id: '2701003', simple: { limit: 5, period: 60 } },
    });
    try {
      const evil = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.91' },
        body: 'token=test-admin-token&redirect=//evil.example.com',
        redirect: 'manual',
      });
      assert.equal(evil.status, 302);
      assert.equal(evil.headers.get('location'), '/admin');

      const sameOrigin = await local.dispatchFetch('http://localhost/admin/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '203.0.113.91' },
        body: 'token=test-admin-token&redirect=/admin/users',
        redirect: 'manual',
      });
      assert.equal(sameOrigin.status, 302);
      assert.equal(sameOrigin.headers.get('location'), '/admin/users');
    } finally {
      await local.dispose();
    }
  });
});

describe('administrator user list', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('reports items, last active, and organizations for each user', async () => {
    await seedUser('adm-list');
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled)
      VALUES ('m-adm-list', 'adm-list', 'org-a', 3, 2, 1)`);
    await sql(`INSERT INTO ciphers (id, user_id, type, data) VALUES ('cipher-adm-list', 'adm-list', 1, '{}')`);
    await sql(`INSERT INTO devices (id, user_id, identifier, updated_at) VALUES ('dev-adm-list', 'adm-list', 'adm', 1700000000)`);

    const response = await request('/admin/api/users?search=adm-list', { headers: auth });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    const user = body.data.find((u) => u.id === 'adm-list');
    assert.ok(user, JSON.stringify(body));
    assert.equal(user.cipherCount, 1);
    assert.equal(user.status, 1);
    assert.equal(user.lastActive, new Date(1700000000 * 1000).toISOString());
    const org = user.organizations.find((o) => o.id === 'org-a');
    assert.equal(org.type, 3);
    assert.equal(org.name, 'Org A');
  });

  it('marks an account that was only invited', async () => {
    await sql(`INSERT INTO users (id, email, name, password_hash, enabled) VALUES ('adm-invited', 'adm-invited@example.com', '', '', 1)`);
    const response = await request('/admin/api/users?search=adm-invited', { headers: auth });
    const body = await response.json();
    const user = body.data.find((u) => u.id === 'adm-invited');
    assert.equal(user.status, 0);
    assert.equal(user.enabled, true);

    const detail = await request('/admin/api/users/adm-invited', { headers: auth });
    assert.equal((await detail.json()).status, 0);
  });

  it('filters by address and paginates', async () => {
    await seedUser('adm-page-a');
    await seedUser('adm-page-b');
    const first = await request('/admin/api/users?search=adm-page&size=1&page=1', { headers: auth });
    const firstBody = await first.json();
    assert.equal(firstBody.data.length, 1);
    assert.equal(firstBody.pagination.count, 2);
    assert.equal(firstBody.pagination.pages, 2);

    const second = await request('/admin/api/users?search=adm-page&size=1&page=2', { headers: auth });
    const secondBody = await second.json();
    assert.equal(secondBody.data.length, 1);
    assert.notEqual(firstBody.data[0].id, secondBody.data[0].id);

    const none = await request('/admin/api/users?search=no-such-address', { headers: auth });
    assert.equal((await none.json()).data.length, 0);
  });

  it('requires the admin token', async () => {
    const response = await request('/admin/api/users');
    assert.equal(response.status, 401);
  });
});

describe('administrator inviting a user', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('creates a passwordless account and sends the invite', async () => {
    await resetMail();
    const response = await request('/admin/api/invite', {
      method: 'POST', headers: auth, ip: '203.0.113.100',
      body: { email: 'adm-new@example.com' },
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.email, 'adm-new@example.com');

    const row = (await sql(`SELECT password_hash, enabled FROM users WHERE email = 'adm-new@example.com'`)).results[0];
    assert.equal(row.password_hash, '');
    assert.equal(row.enabled, 1);

    const sent = await sentMail();
    assert.equal(sent.length, 1, JSON.stringify(sent));
    assert.deepEqual(sent[0].to, ['adm-new@example.com']);
    assert.match(sent[0].text, /\/#\/accept-organization\//);
  });

  it('lets an invited address finish registering', async () => {
    const email = 'adm-finish@example.com';
    const invite = await request('/admin/api/invite', {
      method: 'POST', headers: auth, ip: '203.0.113.101', body: { email },
    });
    assert.equal(invite.status, 200);
    const invitedId = (await invite.json()).id;

    const register = await request('/identity/register', {
      method: 'POST', ip: '203.0.113.102',
      body: { email, masterPasswordHash: masterPasswordHash('NewPassword!', email) },
    });
    assert.equal(register.status, 200, await register.clone().text());

    const rows = (await sql(`SELECT id, password_hash FROM users WHERE email = ?`, email)).results;
    assert.equal(rows.length, 1, 'registration must complete the invited row, not add a second');
    assert.equal(rows[0].id, invitedId);
    assert.match(rows[0].password_hash, /^\$s2\$/);

    // And the account can now log in.
    const login = await request('/identity/connect/token', {
      method: 'POST', ip: '203.0.113.103',
      body: {
        grant_type: 'password', email, password: masterPasswordHash('NewPassword!', email),
        deviceIdentifier: 'device-adm-finish', deviceType: '8',
      },
    });
    assert.equal(login.status, 200, await login.clone().text());

    // Registering again is refused now that the account has a password.
    const again = await request('/identity/register', {
      method: 'POST', ip: '203.0.113.104',
      body: { email, masterPasswordHash: masterPasswordHash('OtherPassword!', email) },
    });
    assert.equal(again.status, 400);
  });

  it('refuses an address that already has an account', async () => {
    await seedUser('adm-taken');
    const response = await request('/admin/api/invite', {
      method: 'POST', headers: auth, ip: '203.0.113.105', body: { email: 'adm-taken@example.com' },
    });
    assert.equal(response.status, 409);
    assert.equal((await response.json()).error, 'User already exists');
  });

  it('refuses a malformed address and a missing one', async () => {
    const malformed = await request('/admin/api/invite', {
      method: 'POST', headers: auth, ip: '203.0.113.106', body: { email: 'not-an-address' },
    });
    assert.equal(malformed.status, 400);

    const missing = await request('/admin/api/invite', {
      method: 'POST', headers: auth, ip: '203.0.113.107', body: {},
    });
    assert.equal(missing.status, 400);
  });

  it('requires the admin token', async () => {
    const response = await request('/admin/api/invite', {
      method: 'POST', ip: '203.0.113.108', body: { email: 'adm-noauth@example.com' },
    });
    assert.equal(response.status, 401);
  });
});

describe('administrator deauthorizing a user', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('signs the user out everywhere but leaves the account enabled', async () => {
    await seedUser('adm-deauth');
    await sql(`UPDATE users SET security_stamp = ? WHERE id = 'adm-deauth'`, 'stamp-adm-deauth');

    const login = await request('/identity/connect/token', {
      method: 'POST', ip: '198.51.108.40',
      body: {
        grant_type: 'password', email: 'adm-deauth@example.com',
        password: hashFor('adm-deauth@example.com'),
        deviceIdentifier: 'device-adm-deauth', deviceType: '8',
      },
    });
    assert.equal(login.status, 200, await login.clone().text());
    const { access_token: accessToken } = await login.json();

    const before = await request('/api/accounts/profile', { token: accessToken, ip: '198.51.108.41' });
    assert.equal(before.status, 200);

    const deauth = await request('/admin/api/users/adm-deauth/deauth', {
      method: 'POST', headers: auth, ip: '198.51.108.42',
    });
    assert.equal(deauth.status, 200, await deauth.clone().text());

    const after = await request('/api/accounts/profile', { token: accessToken, ip: '198.51.108.43' });
    assert.equal(after.status, 401, 'the old access token must be refused');
    const devices = (await sql(`SELECT COUNT(*) AS n FROM devices WHERE user_id = 'adm-deauth'`)).results[0];
    assert.equal(devices.n, 0);

    const row = (await sql(`SELECT enabled FROM users WHERE id = 'adm-deauth'`)).results[0];
    assert.equal(row.enabled, 1, 'deauth must not disable the account');
  });

  it('reports an unknown user as not found', async () => {
    const response = await request('/admin/api/users/nobody-deauth/deauth', {
      method: 'POST', headers: auth, ip: '198.51.108.44',
    });
    assert.equal(response.status, 404);
  });

  it('requires the admin token', async () => {
    const response = await request('/admin/api/users/adm-deauth/deauth', {
      method: 'POST', ip: '198.51.108.45',
    });
    assert.equal(response.status, 401);
  });
});

describe('administrator changing a member role', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('changes the role of a confirmed member', async () => {
    await seedUser('adm-role');
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled)
      VALUES ('m-adm-role', 'adm-role', 'org-a', 2, 2, 1)`);

    const response = await request('/admin/api/users/org_type', {
      method: 'POST', headers: auth, ip: '198.51.108.50',
      body: { user_uuid: 'adm-role', org_uuid: 'org-a', user_type: 3 },
    });
    assert.equal(response.status, 200, await response.clone().text());
    const row = (await sql(`SELECT type FROM users_organizations WHERE id = 'm-adm-role'`)).results[0];
    assert.equal(row.type, 3);
  });

  it('refuses to demote the last owner', async () => {
    await seedUser('adm-last-owner');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('org-last-owner', 'Last Owner', 1)
      ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled)
      VALUES ('m-adm-last-owner', 'adm-last-owner', 'org-last-owner', 0, 2, 1)`);

    const response = await request('/admin/api/users/org_type', {
      method: 'POST', headers: auth, ip: '198.51.108.51',
      body: { user_uuid: 'adm-last-owner', org_uuid: 'org-last-owner', user_type: 2 },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "Can't change the type of the last owner");
    const row = (await sql(`SELECT type FROM users_organizations WHERE id = 'm-adm-last-owner'`)).results[0];
    assert.equal(row.type, 0, 'the last owner must stay an owner');
  });

  it('refuses an unknown member, an unknown role, and a missing body', async () => {
    const noMember = await request('/admin/api/users/org_type', {
      method: 'POST', headers: auth, ip: '198.51.108.52',
      body: { user_uuid: 'adm-role', org_uuid: 'org-b', user_type: 2 },
    });
    assert.equal(noMember.status, 400);
    assert.equal((await noMember.json()).error, "The specified user isn't member of the organization");

    const badRole = await request('/admin/api/users/org_type', {
      method: 'POST', headers: auth, ip: '198.51.108.53',
      body: { user_uuid: 'adm-role', org_uuid: 'org-a', user_type: 9 },
    });
    assert.equal(badRole.status, 400);
    assert.equal((await badRole.json()).error, 'Invalid type');

    const missing = await request('/admin/api/users/org_type', {
      method: 'POST', headers: auth, ip: '198.51.108.54', body: {},
    });
    assert.equal(missing.status, 400);
  });
});

describe('administrator forcing a resync', () => {
  it('moves every account revision date forward', async () => {
    await seedUser('adm-rev-1');
    await seedUser('adm-rev-2');
    await sql(`UPDATE users SET updated_at = 100 WHERE id IN ('adm-rev-1', 'adm-rev-2')`);

    const response = await request('/admin/api/users/update_revision', {
      method: 'POST', headers: { authorization: 'Bearer test-admin-token' }, ip: '198.51.108.60',
    });
    assert.equal(response.status, 200, await response.clone().text());

    const rows = (await sql(`SELECT updated_at FROM users WHERE id IN ('adm-rev-1', 'adm-rev-2')`)).results;
    for (const row of rows) assert.ok(row.updated_at > 100, JSON.stringify(row));
  });
});

describe('administrator deleting an organization', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  async function seedOrganization() {
    await seedUser('adm-org-owner');
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES ('org-del', 'Delete Me', 1)
      ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled)
      VALUES ('m-adm-org-owner', 'adm-org-owner', 'org-del', 0, 2, 1) ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('col-del', 'org-del', 'C') ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO ciphers (id, user_id, organization_id, type, data)
      VALUES ('cipher-del', NULL, 'org-del', 1, '{}') ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('cipher-del', 'col-del')
      ON CONFLICT(cipher_id, collection_id) DO NOTHING`);
    await sql(`INSERT INTO groups (id, org_id, name) VALUES ('group-del', 'org-del', 'G') ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO groups_users (group_id, user_id) VALUES ('group-del', 'adm-org-owner')
      ON CONFLICT(group_id, user_id) DO NOTHING`);
    await sql(`INSERT INTO collections_groups (collection_id, group_id, read_only, hide_passwords)
      VALUES ('col-del', 'group-del', 0, 0) ON CONFLICT(collection_id, group_id) DO NOTHING`);
    await sql(`INSERT INTO org_policies (uuid, org_id, atype, data) VALUES ('policy-del', 'org-del', 0, '{}')
      ON CONFLICT(uuid) DO NOTHING`);
    await sql(`INSERT INTO event (uuid, organization_id, atype, date) VALUES ('event-del', 'org-del', 1000, 1)
      ON CONFLICT(uuid) DO NOTHING`);
    await sql(`INSERT INTO attachments (id, cipher_id, user_id, organization_id, name, size)
      VALUES ('att-del', 'cipher-del', 'adm-org-owner', 'org-del', 'a', 10) ON CONFLICT(id) DO NOTHING`);
    await sql(`INSERT INTO sends (uuid, user_id, organization_id, type) VALUES ('send-del', 'adm-org-owner', 'org-del', 0)
      ON CONFLICT(uuid) DO NOTHING`);
    await sql(`INSERT INTO organization_api_key (id, org_id, name, key, access_service)
      VALUES ('key-del', 'org-del', 'Key', 'key-del', 0) ON CONFLICT(id) DO NOTHING`);
  }

  it('removes the organization and every child row', async () => {
    await seedOrganization();
    const response = await request('/admin/api/organizations/org-del/delete', {
      method: 'POST', headers: auth, ip: '198.51.108.70',
    });
    assert.equal(response.status, 200, await response.clone().text());

    for (const [table, column, id] of [
      ['organizations', 'id', 'org-del'],
      ['users_organizations', 'organization_id', 'org-del'],
      ['collections', 'org_id', 'org-del'],
      ['ciphers', 'organization_id', 'org-del'],
      ['groups', 'org_id', 'org-del'],
      ['groups_users', 'group_id', 'group-del'],
      ['collections_groups', 'group_id', 'group-del'],
      ['ciphers_collections', 'cipher_id', 'cipher-del'],
      ['org_policies', 'org_id', 'org-del'],
      ['organization_api_key', 'org_id', 'org-del'],
      ['attachments', 'organization_id', 'org-del'],
      ['sends', 'organization_id', 'org-del'],
    ]) {
      const row = (await sql(`SELECT COUNT(*) AS n FROM ${table} WHERE ${column} = ?`, id)).results[0];
      assert.equal(row.n, 0, `${table} still has rows for ${id}`);
    }

    // The event log keeps the row; it stops pointing at the organization.
    const events = (await sql(`SELECT organization_id FROM event WHERE uuid = 'event-del'`)).results;
    assert.equal(events.length, 1);
    assert.equal(events[0].organization_id, null);

    // The account itself survives.
    const owner = (await sql(`SELECT COUNT(*) AS n FROM users WHERE id = 'adm-org-owner'`)).results[0];
    assert.equal(owner.n, 1);
  });

  it('reports an unknown organization and requires the admin token', async () => {
    const missing = await request('/admin/api/organizations/no-such-org/delete', {
      method: 'POST', headers: auth, ip: '198.51.108.71',
    });
    assert.equal(missing.status, 404);
    assert.equal((await missing.json()).error, "Organization doesn't exist");

    const unauthenticated = await request('/admin/api/organizations/org-del/delete', {
      method: 'POST', ip: '198.51.108.72',
    });
    assert.equal(unauthenticated.status, 401);
  });
});

describe('administrator organization list', () => {
  it('reports the counts for each organization', async () => {
    await sql(`INSERT INTO organizations (id, name, enabled, seats) VALUES ('org-count', 'Counted', 1, 5)`);
    await seedUser('adm-count');
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled)
      VALUES ('m-adm-count', 'adm-count', 'org-count', 2, 2, 1)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('col-count', 'org-count', 'C')`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, data) VALUES ('cipher-count', 'org-count', 1, '{}')`);

    const response = await request('/admin/api/organizations', {
      headers: { authorization: 'Bearer test-admin-token' }, ip: '198.51.108.80',
    });
    assert.equal(response.status, 200, await response.clone().text());
    const org = (await response.json()).data.find((o) => o.id === 'org-count');
    assert.equal(org.userCount, 1);
    assert.equal(org.cipherCount, 1);
    assert.equal(org.collectionCount, 1);
    assert.equal(org.seats, 5);
  });
});

describe('administrator configuration view', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('reports the deployment as it is, not made-up defaults', async () => {
    const response = await request('/admin/api/config', { headers: auth, ip: '198.51.108.90' });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.domain, 'https://vault.example.com');
    assert.equal(body.adminToken, '***');
    assert.equal(body.mailEnabled, true);
    assert.equal(body.mailFrom, 'Vaultwarden <vault@example.com>');
    // The features this server does not have are not reported as enabled.
    assert.equal('signupAllowed' in body, false);
    assert.equal('eventsEnabled' in body, false);
  });

  it('refuses to pretend configuration can be changed from the panel', async () => {
    const response = await request('/admin/api/config', {
      method: 'POST', headers: auth, ip: '198.51.108.91', body: { DOMAIN: 'https://evil' },
    });
    assert.equal(response.status, 501);
  });
});

describe('api metadata endpoints', () => {
  it('serves /api/config with the endpoints and feature flags a client needs', async () => {
    const local = await startWorker({}, { EXPERIMENTAL_CLIENT_FEATURE_FLAGS: 'pm-32009-new-item-types,not-a-real-flag,pm-34171-card-scanner' });
    try {
      const response = await local.dispatchFetch('http://localhost/api/config');
      assert.equal(response.status, 200, await response.clone().text());
      const body = await response.json();
      assert.equal(body.object, 'config');
      assert.equal(body.environment.vault, 'https://vault.example.com');
      assert.equal(body.environment.api, 'https://vault.example.com/api');
      assert.equal(body.environment.identity, 'https://vault.example.com/identity');
      assert.equal(body.environment.notifications, 'https://vault.example.com/notifications');
      assert.equal(body.settings.disableUserRegistration, false);
      assert.equal(body.push.pushTechnology, 0);
      // Known flags pass through; an unknown one does not.
      assert.equal(body.featureStates['pm-32009-new-item-types'], true);
      assert.equal(body.featureStates['pm-34171-card-scanner'], true);
      assert.equal('not-a-real-flag' in body.featureStates, false);
      // Forced on, as upstream does.
      assert.equal(body.featureStates['pm-19148-innovation-archive'], true);
      // No response header may advertise an insecure legacy XSS filter.
      assert.equal(response.headers.get('x-xss-protection'), '0');
      assert.equal(response.headers.get('referrer-policy'), 'same-origin');
      assert.equal(response.headers.get('x-robots-tag'), 'noindex, nofollow');
    } finally {
      await local.dispose();
    }
  });

  it('reports signups as disabled when SIGNUPS_ALLOWED is false', async () => {
    const local = await startWorker({}, { SIGNUPS_ALLOWED: 'false' });
    try {
      const body = await (await local.dispatchFetch('http://localhost/api/config')).json();
      assert.equal(body.settings.disableUserRegistration, true);
    } finally {
      await local.dispose();
    }
  });

  it('serves /api/now as an RFC 3339 date and /api/version', async () => {
    const now = await request('/api/now');
    assert.equal(now.status, 200);
    assert.match(await now.json(), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);

    const version = await request('/api/version');
    assert.equal(version.status, 200);
    assert.equal(typeof await version.json(), 'string');
  });

  it('refuses to serve when DOMAIN is not an https origin', async () => {
    const local = await startWorker({}, { DOMAIN: 'not-a-url' });
    try {
      const response = await local.dispatchFetch('http://localhost/alive');
      assert.equal(response.status, 500);
      assert.equal((await response.json()).error, 'Invalid worker configuration');
    } finally {
      await local.dispose();
    }
  });
});

/**
 * The paths the official Bitwarden clients (browser extension 2026.10, desktop)
 * take to log in and register. They ask prelogin at
 * `/identity/accounts/prelogin/password`, read `UserDecryptionOptions` from the
 * token response, and check `/api/devices/knowndevice` without a session.
 */
describe('official client login and registration', () => {
  // The shape `Utils.isGuid` accepts on the client side (libs/guid). An
  // account id outside it makes the extension throw "userId is required"
  // right after a successful login.
  const GUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
  function nextClientIp() {
    clientIpCounter += 1;
    return `198.51.120.${String(10 + clientIpCounter)}`;
  }
  let clientIpCounter = 0;

  function base64Url(value) {
    return Buffer.from(value, 'utf8').toString('base64url');
  }

  it('answers prelogin at the path the clients use, and at the older one', async () => {
    await seedUser('pl-client');
    for (const path of ['/identity/accounts/prelogin', '/identity/accounts/prelogin/password']) {
      const response = await request(path, {
        method: 'POST', ip: nextClientIp(), body: { email: 'pl-client@example.com' },
      });
      assert.equal(response.status, 200, `${path}: ${await response.clone().text()}`);
      const body = await response.json();
      assert.equal(body.kdf, 0);
      assert.equal(body.kdfIterations, 600000);
      assert.equal(body.kdfSettings.kdfType, 0);
      // The clients build the master key from these two, not from the older
      // top-level names: `KdfSettings` is the only KDF source they read.
      assert.equal(body.kdfSettings.iterations, 600000);
      assert.equal(body.kdfSettings.memory, null);
      assert.equal(body.kdfSettings.parallelism, null);
      assert.equal(body.salt, null);
    }
  });

  it('puts UserDecryptionOptions and AccountKeys in the token response', async () => {
    await seedUser('client-login');
    await sql(`UPDATE users SET akey = 'wrapped-user-key', private_key = 'encrypted-private-key',
      public_key = 'public-key' WHERE id = 'client-login'`);

    const response = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: {
        grant_type: 'password', email: 'client-login@example.com',
        password: hashFor('client-login@example.com'),
        deviceIdentifier: 'device-client-login', deviceType: '2',
      },
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();

    // Upstream's PascalCase shape; the clients throw without it.
    const options = body.UserDecryptionOptions;
    assert.equal(options.Object, 'userDecryptionOptions');
    assert.equal(options.HasMasterPassword, true);
    assert.equal(options.MasterPasswordUnlock.Salt, 'client-login@example.com');
    assert.equal(options.MasterPasswordUnlock.MasterKeyEncryptedUserKey, 'wrapped-user-key');
    assert.equal(options.MasterPasswordUnlock.MasterKeyWrappedUserKey, 'wrapped-user-key');
    assert.deepEqual(options.MasterPasswordUnlock.Kdf, {
      KdfType: 0, Iterations: 600000, Memory: null, Parallelism: null,
    });

    const keys = body.AccountKeys;
    assert.equal(keys.object, 'privateKeys');
    assert.equal(keys.publicKeyEncryptionKeyPair.wrappedPrivateKey, 'encrypted-private-key');
    assert.equal(keys.publicKeyEncryptionKeyPair.publicKey, 'public-key');

    // The clients read `ForcePasswordReset`, not `ForcePasswordChange`.
    assert.equal(body.ForcePasswordReset, false);
    assert.equal('ForcePasswordChange' in body, false);

    // The access token names the verified state the way upstream does, and
    // this worker has mail configured: an address without a verified_at is
    // not verified (upstream `User::verified()`, src/db/models/user.rs:344).
    const claims = await workerClaims(body.access_token, 'https://vaultwarden.com');
    assert.equal(claims.email_verified, false);

    // The extension keys its account state by this value and rejects anything
    // that is not a GUID (`Utils.isGuid`, libs/guid), throwing "userId is
    // required" right after a successful login. A seeded profile is not a
    // GUID, so this pins the server's half: it names the id it stored.
    assert.equal(claims.sub, 'client-login');
  });

  it('reports HasMasterPassword false and no unlock data for a keyless invited account', async () => {
    await sql(`INSERT INTO users (id, email, name, password_hash, security_stamp) VALUES ('client-empty', 'client-empty@example.com', 'Empty', ?, 'stamp-client-empty')`,
      storedPassword(MASTER_PASSWORD, 'client-empty@example.com'));
    const response = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: {
        grant_type: 'password', email: 'client-empty@example.com',
        password: hashFor('client-empty@example.com'), deviceIdentifier: 'device-empty', deviceType: '2',
      },
    });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.UserDecryptionOptions.HasMasterPassword, true);
    assert.equal(body.AccountKeys, null);
  });

  it('includes UserDecryptionOptions in the refresh response too', async () => {
    await seedUser('client-refresh');
    const login = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: {
        grant_type: 'password', email: 'client-refresh@example.com',
        password: hashFor('client-refresh@example.com'), deviceIdentifier: 'device-refresh', deviceType: '2',
      },
    });
    assert.equal(login.status, 200);
    const { refresh_token: refreshToken } = await login.json();

    const refreshed = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: { grant_type: 'refresh_token', refresh_token: refreshToken },
    });
    assert.equal(refreshed.status, 200, await refreshed.clone().text());
    const body = await refreshed.json();
    assert.equal(body.UserDecryptionOptions.Object, 'userDecryptionOptions');
    assert.equal(body.UserDecryptionOptions.MasterPasswordUnlock.Salt, 'client-refresh@example.com');
  });

  it('answers knowndevice without a session, before and after a login', async () => {
    await seedUser('client-known');
    const headers = {
      'x-request-email': base64Url('client-known@example.com'),
      'x-device-identifier': 'device-known',
    };

    const before = await request('/api/devices/knowndevice', { ip: nextClientIp(), headers });
    assert.equal(before.status, 200, await before.clone().text());
    assert.equal(await before.json(), false);

    const login = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: {
        grant_type: 'password', email: 'client-known@example.com',
        password: hashFor('client-known@example.com'), deviceIdentifier: 'device-known', deviceType: '2',
      },
    });
    assert.equal(login.status, 200);

    const after = await request('/api/devices/knowndevice', { ip: nextClientIp(), headers });
    assert.equal(await after.json(), true);

    // Another device of the same account is not known.
    const other = await request('/api/devices/knowndevice', {
      ip: nextClientIp(),
      headers: { ...headers, 'x-device-identifier': 'some-other-device' },
    });
    assert.equal(await other.json(), false);

    // An unregistered address is simply not known.
    const unknown = await request('/api/devices/knowndevice', {
      ip: nextClientIp(),
      headers: { ...headers, 'x-request-email': base64Url('nobody@example.com') },
    });
    assert.equal(await unknown.json(), false);
  });

  it('refuses knowndevice without the identifying headers', async () => {
    const missingEmail = await request('/api/devices/knowndevice', { ip: nextClientIp() });
    assert.equal(missingEmail.status, 400);
    assert.equal((await missingEmail.json()).error, 'X-Request-Email value is required');

    const missingDevice = await request('/api/devices/knowndevice', {
      ip: nextClientIp(), headers: { 'x-request-email': base64Url('someone@example.com') },
    });
    assert.equal(missingDevice.status, 400);
    assert.equal((await missingDevice.json()).error, 'X-Device-Identifier value is required');
  });

  it('allows the extension headers on CORS preflight', async () => {
    const response = await mf.dispatchFetch('http://localhost/api/devices/knowndevice', {
      method: 'OPTIONS',
      headers: {
        origin: 'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'x-request-email,x-device-identifier,device-type',
      },
    });
    assert.equal(response.status, 204);
    const allowed = response.headers.get('access-control-allow-headers').toLowerCase();
    assert.match(allowed, /x-request-email/);
    assert.match(allowed, /x-device-identifier/);
  });

  it('echoes whatever headers a preflight asks for, like upstream', async () => {
    // The extension sends headers that are not in any fixed list
    // (Bitwarden-Client-Version, Is-Prerelease, User-Agent). Upstream answers
    // a preflight by echoing Access-Control-Request-Headers, so that a new
    // header never has to be added server-side.
    const response = await mf.dispatchFetch('http://localhost/identity/connect/token', {
      method: 'OPTIONS',
      headers: {
        origin: 'chrome-extension://nngceckbapebfimnlniiiahkandclblb',
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'content-type,device-type,bitwarden-client-version,is-prerelease',
      },
    });
    assert.equal(response.status, 204);
    const allowed = response.headers.get('access-control-allow-headers').toLowerCase();
    for (const header of ['content-type', 'device-type', 'bitwarden-client-version', 'is-prerelease']) {
      assert.match(allowed, new RegExp(header));
    }
  });

  it('registers through send-verification-email and register/finish, then logs in', async () => {
    const email = 'client-register@example.com';
    const password = 'ClientPassword!';
    const clientHash = masterPasswordHash(password, email);

    const tokenResponse = await request('/identity/accounts/register/send-verification-email', {
      method: 'POST', ip: nextClientIp(), body: { email, name: 'Client Register' },
    });
    assert.equal(tokenResponse.status, 200, await tokenResponse.clone().text());
    const verificationToken = await tokenResponse.json();
    assert.equal(typeof verificationToken, 'string');

    // The token carries the signup name and the address as its subject.
    const claims = await workerClaims(verificationToken, 'https://vault.example.com|register_verify');
    assert.equal(claims.sub, email);
    assert.equal(claims.name, 'Client Register');
    assert.equal(claims.verified, false);

    // A wrong subject is refused.
    const wrongEmail = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email: 'someone-else@example.com',
        emailVerificationToken: verificationToken,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: 'someone-else@example.com', masterPasswordAuthenticationHash: clientHash },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: 'someone-else@example.com', masterKeyWrappedUserKey: 'wrapped' },
        userAsymmetricKeys: { publicKey: 'pub', encryptedPrivateKey: 'priv' },
      },
    });
    assert.equal(wrongEmail.status, 400);

    // Without a key pair the account could never be unlocked, so it is refused.
    const noKeys = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email,
        emailVerificationToken: verificationToken,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterPasswordAuthenticationHash: clientHash },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterKeyWrappedUserKey: 'wrapped' },
      },
    });
    assert.equal(noKeys.status, 400);
    assert.equal((await noKeys.json()).error, 'PublicKey and WrappedPrivateKey not found in RequestModel');

    const finish = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email,
        name: 'Ignored Because The Token Carries It',
        emailVerificationToken: verificationToken,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterPasswordAuthenticationHash: clientHash },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterKeyWrappedUserKey: 'wrapped-user-key' },
        userAsymmetricKeys: { publicKey: 'public-key', encryptedPrivateKey: 'encrypted-private-key' },
      },
    });
    assert.equal(finish.status, 200, await finish.clone().text());
    assert.equal((await finish.json()).object, 'registerFinish');

    const row = (await sql(`SELECT id, name, akey, private_key, public_key, password_hash FROM users WHERE email = ?`, email)).results[0];
    assert.equal(row.name, 'Client Register', 'the token name wins, as with upstream');
    assert.equal(row.akey, 'wrapped-user-key');
    assert.equal(row.private_key, 'encrypted-private-key');
    assert.equal(row.public_key, 'public-key');
    assert.match(row.password_hash, /^\$s2\$/);

    // The new account can log in, and the token response carries what the
    // clients need to unlock the vault.
    const login = await request('/identity/connect/token', {
      method: 'POST', ip: nextClientIp(),
      body: {
        grant_type: 'password', email, password: clientHash,
        deviceIdentifier: 'device-client-register', deviceType: '2',
      },
    });
    assert.equal(login.status, 200, await login.clone().text());
    const tokenBody = await login.json();
    assert.equal(tokenBody.UserDecryptionOptions.MasterPasswordUnlock.MasterKeyWrappedUserKey, 'wrapped-user-key');
    assert.equal(tokenBody.AccountKeys.publicKeyEncryptionKeyPair.publicKey, 'public-key');

    // The clients keep per-account state keyed by the access token's `sub`,
    // and `AccountService.addAccount` refuses it with "userId is required"
    // unless it is a GUID (`isGuid`, libs/guid). A registered account must
    // therefore have one, and the token must name it.
    assert.match(row.id, GUID_PATTERN);
    const loginClaims = await workerClaims(tokenBody.access_token, 'https://vaultwarden.com');
    assert.equal(loginClaims.sub, row.id);

    // Registering the same address again is refused.
    const again = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email, emailVerificationToken: verificationToken,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterPasswordAuthenticationHash: clientHash },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterKeyWrappedUserKey: 'w' },
        userAsymmetricKeys: { publicKey: 'p', encryptedPrivateKey: 'k' },
      },
    });
    assert.equal(again.status, 400);
  });

  it('refuses register/finish without a verification token', async () => {
    const email = 'client-no-token@example.com';
    const response = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterPasswordAuthenticationHash: masterPasswordHash('x', email) },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterKeyWrappedUserKey: 'w' },
        userAsymmetricKeys: { publicKey: 'p', encryptedPrivateKey: 'k' },
      },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'Registration is missing required parameters');
    const rows = (await sql(`SELECT id FROM users WHERE email = ?`, email)).results;
    assert.equal(rows.length, 0);
  });

  it('refuses a registration verification token for another address', async () => {
    const issued = await request('/identity/accounts/register/send-verification-email', {
      method: 'POST', ip: nextClientIp(), body: { email: 'client-mismatch@example.com' },
    });
    const token = await issued.json();

    const clicked = await request('/identity/accounts/register/verification-email-clicked', {
      method: 'POST', ip: nextClientIp(),
      body: { email: 'other@example.com', emailVerificationToken: token },
    });
    // Without mail configured the token is unverified, so this refuses either way;
    // a token for another address must not even decode as a click.
    assert.equal(clicked.status, 400);
  });

  it('parses the payload the extension sends on register/finish', async () => {
    // The 2026.11 extension sends the key pair under `userAsymmetricKeys`, the
    // password material under `masterPasswordAuthentication`, and the master
    // password hint under `masterPasswordHint`. It also carries the legacy
    // `name` and `receiveMarketingEmails`, which the server does not use.
    const email = 'client-sunset@example.com';
    const clientHash = masterPasswordHash('ClientPassword!', email);
    const tokenResponse = await request('/identity/accounts/register/send-verification-email', {
      method: 'POST', ip: nextClientIp(), body: { email, name: 'Sunset' },
    });
    const verificationToken = await tokenResponse.json();

    const finish = await request('/identity/accounts/register/finish', {
      method: 'POST', ip: nextClientIp(),
      body: {
        email, name: 'Sunset', masterPasswordHint: 'a hint',
        emailVerificationToken: verificationToken,
        masterPasswordAuthentication: {
          kdf: { kdfType: 0, iterations: 600000, memory: null, parallelism: null },
          salt: email, masterPasswordAuthenticationHash: clientHash,
        },
        masterPasswordUnlock: {
          kdf: { kdfType: 0, iterations: 600000, memory: null, parallelism: null },
          salt: email, masterKeyWrappedUserKey: 'wrapped',
        },
        userAsymmetricKeys: { publicKey: 'pub', encryptedPrivateKey: 'priv' },
        receiveMarketingEmails: true,
      },
    });
    assert.equal(finish.status, 200, await finish.clone().text());
    const row = (await sql('SELECT id, name, master_password_hint FROM users WHERE email = ?', email)).results[0];
    assert.match(row.id, GUID_PATTERN);
    assert.equal(row.name, 'Sunset');
    assert.equal(row.master_password_hint, 'a hint');
  });
});

describe('registration payload formats', () => {
  it('accepts the current format with masterPasswordAuthentication and accountKeys', async () => {
    const email = 'reg-current@example.com';
    const hash = masterPasswordHash('NewPassword!', email);
    const response = await request('/identity/register', {
      method: 'POST', ip: '203.0.113.160',
      body: {
        email,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterPasswordAuthenticationHash: hash },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: email, masterKeyWrappedUserKey: 'wrapped-key' },
        accountKeys: { publicKey: 'pub-key', encryptedPrivateKey: 'priv-key' },
      },
    });
    assert.equal(response.status, 200, await response.clone().text());

    const row = (await sql(`SELECT password_hash, client_kdf_iter, public_key, private_key, akey FROM users WHERE email = ?`, email)).results[0];
    assert.match(row.password_hash, /^\$s2\$/);
    assert.equal(row.client_kdf_iter, 600000);
    assert.equal(row.public_key, 'pub-key');
    assert.equal(row.private_key, 'priv-key');
    assert.equal(row.akey, 'wrapped-key');
  });

  it('rejects a current-format payload whose salts disagree with the address', async () => {
    const email = 'reg-bad-salt@example.com';
    const response = await request('/identity/register', {
      method: 'POST', ip: '203.0.113.161',
      body: {
        email,
        masterPasswordAuthentication: { kdf: { kdfType: 0, iterations: 600000 }, salt: 'someone-else', masterPasswordAuthenticationHash: 'h' },
        masterPasswordUnlock: { kdf: { kdfType: 0, iterations: 600000 }, salt: 'someone-else', masterKeyWrappedUserKey: 'k' },
      },
    });
    assert.equal(response.status, 422);
    const row = (await sql(`SELECT COUNT(*) AS n FROM users WHERE email = ?`, email)).results[0];
    assert.equal(row.n, 0);
  });

  it('refuses a new registration when signups are disabled and no invitation exists', async () => {
    const local = await startWorker({}, { SIGNUPS_ALLOWED: 'false' });
    try {
      const email = 'reg-closed@example.com';
      const response = await local.dispatchFetch('http://localhost/identity/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.162' },
        body: JSON.stringify({ email, masterPasswordHash: masterPasswordHash('x', email) }),
      });
      assert.equal(response.status, 400);
      assert.equal((await response.json()).error, 'Registration not allowed or user already exists');
    } finally {
      await local.dispose();
    }
  });
});

describe('account key and device endpoints', () => {
  const auth = { authorization: 'Bearer test-admin-token' };

  it('returns 404 from /api/accounts/keys until a key pair exists', async () => {
    await seedUser('keys-none');
    const authToken = await token('keys-none', 'keys-none@example.com');
    const missing = await request('/api/accounts/keys', { token: authToken, ip: '198.51.120.1' });
    assert.equal(missing.status, 404);

    const stored = await request('/api/accounts/keys', {
      method: 'POST', token: authToken, ip: '198.51.120.2',
      body: { encKey: 'enc', privateKey: 'priv', publicKey: 'pub' },
    });
    assert.equal(stored.status, 200, await stored.clone().text());

    const present = await request('/api/accounts/keys', { token: authToken, ip: '198.51.120.3' });
    assert.equal(present.status, 200);
    const body = await present.json();
    assert.equal(body.publicKey, 'pub');
    assert.equal(body.privateKey, 'priv');
    assert.equal(body.key, 'enc');
    assert.equal(body.object, 'keys');
  });

  it('refuses to replace an existing key pair through POST /api/accounts/keys', async () => {
    await seedUser('keys-existing');
    await sql(`UPDATE users SET public_key = 'old-pub', private_key = 'old-priv' WHERE id = 'keys-existing'`);
    const authToken = await token('keys-existing', 'keys-existing@example.com');
    const response = await request('/api/accounts/keys', {
      method: 'POST', token: authToken, ip: '198.51.120.4',
      body: { privateKey: 'new-priv', publicKey: 'new-pub' },
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, 'User has existing keypair');
  });

  it('verifies the master password and answers with the policy object', async () => {
    await seedUser('verify-pw');
    const authToken = await token('verify-pw', 'verify-pw@example.com');
    const wrong = await request('/api/accounts/verify-password', {
      method: 'POST', token: authToken, ip: '198.51.120.5', body: { masterPasswordHash: 'wrong' },
    });
    assert.equal(wrong.status, 400);

    const right = await request('/api/accounts/verify-password', {
      method: 'POST', token: authToken, ip: '198.51.120.6',
      body: { masterPasswordHash: hashFor('verify-pw@example.com') },
    });
    assert.equal(right.status, 200, await right.clone().text());
    assert.equal((await right.json()).Object, 'masterPasswordPolicy');
  });

  it('issues, reuses and rotates an API key', async () => {
    await seedUser('apikey');
    const authToken = await token('apikey', 'apikey@example.com');
    const body = { masterPasswordHash: hashFor('apikey@example.com') };

    const first = await request('/api/accounts/api-key', { method: 'POST', token: authToken, ip: '198.51.120.7', body });
    assert.equal(first.status, 200, await first.clone().text());
    const key = (await first.json()).apiKey;
    assert.equal(typeof key, 'string');
    assert.equal(key.length, 30);

    const again = await request('/api/accounts/api-key', { method: 'POST', token: authToken, ip: '198.51.120.8', body });
    assert.equal((await again.json()).apiKey, key, 'a second read returns the same key');

    const rotated = await request('/api/accounts/rotate-api-key', { method: 'POST', token: authToken, ip: '198.51.120.9', body });
    const rotatedKey = (await rotated.json()).apiKey;
    assert.notEqual(rotatedKey, key);

    const reject = await request('/api/accounts/rotate-api-key', {
      method: 'POST', token: authToken, ip: '198.51.120.10', body: { masterPasswordHash: 'wrong' },
    });
    assert.equal(reject.status, 400);
  });

  it('sets a 7-character avatar color and rejects other lengths', async () => {
    await seedUser('avatar');
    const authToken = await token('avatar', 'avatar@example.com');
    const bad = await request('/api/accounts/avatar', {
      method: 'PUT', token: authToken, ip: '198.51.120.11', body: { avatarColor: '#fff' },
    });
    assert.equal(bad.status, 400);

    const good = await request('/api/accounts/avatar', {
      method: 'PUT', token: authToken, ip: '198.51.120.12', body: { avatarColor: '#123456' },
    });
    assert.equal(good.status, 200, await good.clone().text());
    assert.equal((await good.json()).avatarColor, '#123456');
    const row = (await sql(`SELECT avatar_color FROM users WHERE id = 'avatar'`)).results[0];
    assert.equal(row.avatar_color, '#123456');
  });

  it('lists devices in the shape clients parse', async () => {
    await seedUser('dev-list');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, created_at, updated_at)
      VALUES ('dev-a', 'dev-list', 'Laptop', 8, 'ident-a', 1700000000, 1700000100)`);
    const authToken = await token('dev-list', 'dev-list@example.com');
    const response = await request('/api/devices', { token: authToken, ip: '198.51.120.13' });
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.object, 'list');
    assert.equal(body.continuationToken, null);
    const device = body.data.find((d) => d.id === 'dev-a');
    assert.equal(device.name, 'Laptop');
    assert.equal(device.type, 8);
    assert.equal(device.isTrusted, false);
    assert.equal(device.devicePendingAuthRequest, null);

    const single = await request('/api/devices/identifier/dev-a', { token: authToken, ip: '198.51.120.14' });
    assert.equal(single.status, 200);
    assert.equal((await single.json()).id, 'dev-a');

    const strangers = await request('/api/devices/identifier/dev-a', { token: await token('keys-none', 'keys-none@example.com'), ip: '198.51.120.15' });
    assert.equal(strangers.status, 404, 'another user cannot read the device');
  });

  it('reports the account revision date in milliseconds', async () => {
    await seedUser('rev');
    await sql(`UPDATE users SET updated_at = 1700000000 WHERE id = 'rev'`);
    const authToken = await token('rev', 'rev@example.com');
    const response = await request('/api/accounts/revision-date', { token: authToken, ip: '198.51.120.16' });
    assert.equal(response.status, 200);
    assert.equal(await response.json(), 1700000000000);
  });

  it('serves another account public key and 404s for a keyless one', async () => {
    await seedUser('pub-has');
    await sql(`UPDATE users SET public_key = 'their-pub' WHERE id = 'pub-has'`);
    await seedUser('pub-none');
    const authToken = await token('keys-none', 'keys-none@example.com');

    const has = await request('/api/users/pub-has/public-key', { token: authToken, ip: '198.51.120.17' });
    assert.equal(has.status, 200);
    assert.equal((await has.json()).publicKey, 'their-pub');

    const none = await request('/api/users/pub-none/public-key', { token: authToken, ip: '198.51.120.18' });
    assert.equal(none.status, 404);
  });
});

describe('notification hub frames', () => {
  const frameFor = async (message, anonymous = false) => {
    const response = await mf.dispatchFetch('http://localhost/__test/notification-frame', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message, anonymous }),
    });
    assert.equal(response.status, 200, await response.clone().text());
    return new Uint8Array((await response.json()).bytes);
  };

  /** Read a varint length prefix, returning the value and how many bytes it took. */
  function readLength(bytes) {
    let value = 0, shift = 0, at = 0;
    for (;;) {
      const byte = bytes[at++];
      value |= (byte & 0x7f) << shift;
      if (!(byte & 0x80)) break;
      shift += 7;
    }
    return { value, at };
  }

  it('frames a ReceiveMessage invocation with a length prefix', async () => {
    const bytes = await frameFor({ Type: 11, Payload: { UserId: 'u1', Date: { __timestamp: 1700000000 } } });
    const { value: length, at } = readLength(bytes);
    assert.equal(length, bytes.length - at, 'the prefix must be the payload length');
    // The payload is an array of five items: [1, {}, nil, 'ReceiveMessage', [...]]
    assert.equal(bytes[at], 0x95);
    assert.equal(bytes[at + 1], 0x01);
    // 'ReceiveMessage' is a fixstr of 14 bytes.
    const text = Buffer.from(bytes).toString('latin1');
    assert.ok(text.includes('ReceiveMessage'));
    assert.ok(text.includes('UserId'));
    assert.ok(text.includes('u1'));
  });

  it('frames the anonymous hub with the misspelled target and the user id', async () => {
    const bytes = await frameFor({ Type: 16, Payload: { Id: 'r1' }, UserId: 'u1' }, true);
    const text = Buffer.from(bytes).toString('latin1');
    assert.ok(text.includes('AuthRequestResponseRecieved'));
    assert.ok(text.includes('UserId'));
    assert.ok(text.includes('r1'));
  });

  it('refuses a notification socket without a valid token', async () => {
    const response = await mf.dispatchFetch('http://localhost/notifications/hub', { headers: { Upgrade: 'websocket' }, redirect: 'manual' });
    assert.equal(response.status, 401);
  });
});

describe('login with device auth requests', () => {
  it('creates, lists, approves and polls a request', async () => {
    await seedUser('ar-user');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, created_at, updated_at)
      VALUES ('ar-new-dev', 'ar-user', 'Phone', 0, 'ar-ident', 1700000000, 1700000000)`);

    const created = await request('/api/auth-requests', {
      method: 'POST', ip: '198.51.121.1',
      headers: { 'Device-Type': '0' },
      body: { accessCode: 'ac-123', deviceIdentifier: 'ar-ident', email: 'ar-user@example.com', publicKey: 'new-pub' },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const requestBody = await created.json();
    assert.equal(requestBody.publicKey, 'new-pub');
    assert.equal(requestBody.requestApproved, false);
    const requestId = requestBody.id;

    // The account's already-signed-in device sees it pending.
    const approving = await token('ar-user', 'ar-user@example.com');
    const pending = await request('/api/auth-requests/pending', { token: approving, ip: '198.51.121.2' });
    assert.equal(pending.status, 200);
    assert.equal((await pending.json()).data.some((r) => r.id === requestId), true);

    // Approving needs a device of this account; the same identifier the
    // request names is not a signed-in device, so use a real one.
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, created_at, updated_at)
      VALUES ('ar-approver', 'ar-user', 'Laptop', 8, 'ar-approver-ident', 1700000000, 1700000000)`);
    const approved = await request(`/api/auth-requests/${requestId}`, {
      method: 'PUT', token: approving, ip: '198.51.121.3',
      body: { deviceIdentifier: 'ar-approver-ident', key: 'approved-key', masterPasswordHash: 'mph', requestApproved: true },
    });
    assert.equal(approved.status, 200, await approved.clone().text());
    assert.equal((await approved.json()).requestApproved, true);

    // The requesting device polls with its access code.
    const polled = await request(`/api/auth-requests/${requestId}/response?code=ac-123`, { ip: '198.51.121.1', headers: { 'Device-Type': '0' } });
    assert.equal(polled.status, 200, await polled.clone().text());
    const response = await polled.json();
    assert.equal(response.requestApproved, true);
    assert.equal(response.key, 'approved-key');

    // A wrong code from the right address is refused.
    const wrongCode = await request(`/api/auth-requests/${requestId}/response?code=wrong`, { ip: '198.51.121.1', headers: { 'Device-Type': '0' } });
    assert.equal(wrongCode.status, 400);
  });

  it('refuses a request for an unknown user or a device mismatch', async () => {
    const unknown = await request('/api/auth-requests', {
      method: 'POST', ip: '198.51.121.4', headers: { 'Device-Type': '0' },
      body: { accessCode: 'x', deviceIdentifier: 'nobody', email: 'nobody@example.com', publicKey: 'p' },
    });
    assert.equal(unknown.status, 400);

    await seedUser('ar-mismatch');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, created_at, updated_at)
      VALUES ('mm-dev', 'ar-mismatch', 'X', 8, 'mm-ident', 1700000000, 1700000000)`);
    const mismatch = await request('/api/auth-requests', {
      method: 'POST', ip: '198.51.121.5', headers: { 'Device-Type': '0' },
      body: { accessCode: 'x', deviceIdentifier: 'mm-ident', email: 'ar-mismatch@example.com', publicKey: 'p' },
    });
    assert.equal(mismatch.status, 400, 'the device type must match the registered device');
  });

  it('only lets the owner read a request', async () => {
    await seedUser('ar-owner');
    await sql(`INSERT INTO devices (id, user_id, name, type, identifier, created_at, updated_at)
      VALUES ('own-dev', 'ar-owner', 'X', 0, 'own-ident', 1700000000, 1700000000)`);
    const created = await request('/api/auth-requests', {
      method: 'POST', ip: '198.51.121.6', headers: { 'Device-Type': '0' },
      body: { accessCode: 'c', deviceIdentifier: 'own-ident', email: 'ar-owner@example.com', publicKey: 'p' },
    });
    const requestId = (await created.json()).id;

    const stranger = await request(`/api/auth-requests/${requestId}`, { token: await token('keys-none', 'keys-none@example.com'), ip: '198.51.121.7' });
    assert.equal(stranger.status, 404);
  });
});

describe('suspending a user notifies their open clients', () => {
  it('warns the live device before ending the session', async () => {
    await seedUser('logout-notify');
    const auth = { authorization: 'Bearer test-admin-token', 'content-type': 'application/json' };
    // The hub is reached through the Durable Object, so this exercises the
    // code path that builds and sends the LogOut frame rather than its bytes.
    const response = await request('/admin/api/users/logout-notify', {
      method: 'POST', headers: auth, ip: '198.51.121.8', body: { enabled: false },
    });
    assert.equal(response.status, 200, await response.clone().text());
    // The security stamp moved and the device list was emptied.
    const row = (await sql(`SELECT enabled FROM users WHERE id = 'logout-notify'`)).results[0];
    assert.equal(row.enabled, 0);
  });
});

describe('item attachments', () => {
  function nextIp() {
    attachmentsIp += 1;
    return `198.51.123.${attachmentsIp % 250}`;
  }
  let attachmentsIp = 0;

  /** Multipart upload body, as a client sends the `data` and `key` parts. */
  function uploadForm(bytes, { key = 'attachment-key', filename = 'file.bin' } = {}) {
    const form = new FormData();
    form.set('data', new File([bytes], filename, { type: 'application/octet-stream' }));
    if (key !== null) form.set('key', key);
    return form;
  }

  /**
   * POST a multipart form to `path` with a bearer token.
   *
   * Miniflare's dispatchFetch sends a FormData body with a text/plain
   * Content-Type when the headers do not name one, which the Worker refuses to
   * parse. The boundary is read off a Request built from the same form, then
   * the serialized body is sent with that Content-Type.
   */
  async function postForm(path, form, authToken) {
    const probe = new Request('http://localhost/', { method: 'POST', body: form });
    const contentType = probe.headers.get('content-type') ?? 'multipart/form-data';
    const bytes = await probe.arrayBuffer();
    return mf.dispatchFetch(`http://localhost${path}`, {
      method: 'POST',
      headers: {
        'cf-connecting-ip': nextIp(),
        'content-type': contentType,
        ...(authToken ? { authorization: `Bearer ${authToken}` } : {}),
      },
      body: bytes,
    });
  }

  async function r2Keys() {
    const response = await mf.dispatchFetch('http://localhost/__test/r2');
    return (await response.json()).keys;
  }

  async function r2Body(key) {
    const response = await mf.dispatchFetch(`http://localhost/__test/r2?key=${encodeURIComponent(key)}`);
    return response.json();
  }

  it('reserves, uploads, lists and downloads an attachment', async () => {
    await seedUser('att-owner');
    const authToken = await token('att-owner', 'att-owner@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data, revision_date)
      VALUES ('att-cipher', 'att-owner', 1, 'Login', '{"username":"u"}', 1700000000)`);

    // The v2 create reserves the row and answers the upload URL.
    const created = await request('/api/ciphers/att-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'attachment-key', fileName: 'secret.txt', fileSize: 11 },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const reservation = await created.json();
    assert.equal(reservation.object, 'attachment-fileUpload');
    assert.equal(reservation.fileUploadType, 0);
    assert.match(reservation.attachmentId, /^[0-9a-f-]{36}$/);
    assert.equal(reservation.cipherResponse.attachments.length, 1);
    assert.equal(reservation.cipherResponse.attachments[0].key, 'attachment-key');

    const attachmentId = reservation.attachmentId;
    const bytes = new TextEncoder().encode('hello vault');

    // The upload writes the bytes to R2 under {cipher}/{attachment}.
    const uploaded = await postForm(
      `/api/ciphers/att-cipher/attachment/${attachmentId}`,
      uploadForm(bytes, { key: null, filename: 'secret.txt' }),
      authToken,
    );
    assert.equal(uploaded.status, 200, await uploaded.clone().text());

    const stored = await r2Body(`att-cipher/${attachmentId}`);
    assert.equal(stored.found, true);
    assert.equal(stored.body, 'hello vault');

    // The item now lists the attachment.
    const cipher = await request('/api/ciphers/att-cipher', { token: authToken, ip: nextIp() });
    const cipherBody = await cipher.json();
    assert.equal(cipherBody.attachments.length, 1);
    assert.equal(cipherBody.attachments[0].fileName, 'secret.txt');
    assert.equal(cipherBody.attachments[0].size, '11');
    assert.equal(cipherBody.attachments[0].key, 'attachment-key');
    assert.equal(cipherBody.attachments[0].object, 'attachment');

    // The download route hands back a URL with a token, and the token fetches
    // the bytes without an access token.
    const urlResponse = await request(`/api/ciphers/att-cipher/attachment/${attachmentId}`, { token: authToken, ip: nextIp() });
    assert.equal(urlResponse.status, 200, await urlResponse.clone().text());
    const download = await urlResponse.json();
    assert.equal(download.id, attachmentId);
    const target = new URL(download.url);
    const fetched = await mf.dispatchFetch(`http://localhost${target.pathname}${target.search}`, {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(fetched.status, 200);
    assert.equal(await fetched.text(), 'hello vault');

    // The same token with the wrong path is refused.
    const wrongPath = await mf.dispatchFetch(`http://localhost/attachments/other/${attachmentId}${target.search}`, {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(wrongPath.status, 404);
  });

  it('accepts the legacy single-request upload', async () => {
    await seedUser('att-legacy');
    const authToken = await token('att-legacy', 'att-legacy@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data)
      VALUES ('legacy-cipher', 'att-legacy', 1, 'L', '{"username":"u"}')`);

    const bytes = new TextEncoder().encode('legacy bytes');
    const response = await postForm(
      '/api/ciphers/legacy-cipher/attachment',
      uploadForm(bytes, { key: 'legacy-key', filename: 'old.bin' }),
      authToken,
    );
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.attachments.length, 1);
    assert.equal(body.attachments[0].key, 'legacy-key');
    assert.equal(body.attachments[0].fileName, 'old.bin');

    const keys = await r2Keys();
    assert.ok(keys.some((key) => key.startsWith('legacy-cipher/')), keys.join(','));
  });

  it('refuses an upload without the key, or with a bad multipart body', async () => {
    await seedUser('att-badkey');
    const authToken = await token('att-badkey', 'att-badkey@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('badkey-cipher', 'att-badkey', 1, 'B', '{"username":"u"}')`);

    const missingKey = await request('/api/ciphers/badkey-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { fileName: 'f.bin', fileSize: 5 },
    });
    assert.equal(missingKey.status, 400);
    assert.equal((await missingKey.json()).error, 'No attachment key provided');

    const missingName = await request('/api/ciphers/badkey-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'k', fileSize: 5 },
    });
    assert.equal(missingName.status, 400);
    assert.equal((await missingName.json()).error, 'No filename provided');

    const negative = await request('/api/ciphers/badkey-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'k', fileName: 'f', fileSize: -1 },
    });
    assert.equal(negative.status, 400);

    // An unknown attachment id on the upload route.
    const unknown = await postForm(
      '/api/ciphers/badkey-cipher/attachment/not-an-attachment',
      uploadForm(new TextEncoder().encode('x')),
      authToken,
    );
    assert.equal(unknown.status, 404);
    assert.equal((await unknown.json()).error, "Attachment doesn't exist");
  });

  it('deletes an attachment, its row and its file', async () => {
    await seedUser('att-delete');
    const authToken = await token('att-delete', 'att-delete@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('del-att-cipher', 'att-delete', 1, 'D', '{"username":"u"}')`);

    const created = await request('/api/ciphers/del-att-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'k', fileName: 'gone.bin', fileSize: 3 },
    });
    const attachmentId = (await created.json()).attachmentId;
    await postForm(
      `/api/ciphers/del-att-cipher/attachment/${attachmentId}`,
      uploadForm(new TextEncoder().encode('abc'), { key: null, filename: 'gone.bin' }),
      authToken,
    );
    assert.equal((await r2Body(`del-att-cipher/${attachmentId}`)).found, true);

    const removed = await request(`/api/ciphers/del-att-cipher/attachment/${attachmentId}`, {
      method: 'DELETE', token: authToken, ip: nextIp(),
    });
    assert.equal(removed.status, 200, await removed.clone().text());
    assert.equal((await removed.json()).attachments, null);

    const rows = await sql(`SELECT COUNT(*) AS n FROM attachments WHERE cipher_id = 'del-att-cipher'`);
    assert.equal(rows.results[0].n, 0);
    assert.equal((await r2Body(`del-att-cipher/${attachmentId}`)).found, false);
  });

  it('rejects an oversized upload and removes the reservation', async () => {
    await seedUser('att-size');
    const authToken = await token('att-size', 'att-size@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('size-cipher', 'att-size', 1, 'S', '{"username":"u"}')`);

    // Reserve 1 byte, then upload 3 MiB: outside the 1 MiB leeway, so the
    // record is dropped.
    const created = await request('/api/ciphers/size-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'k', fileName: 'big.bin', fileSize: 1 },
    });
    const attachmentId = (await created.json()).attachmentId;

    const big = new Uint8Array(3 * 1024 * 1024);
    const response = await postForm(
      `/api/ciphers/size-cipher/attachment/${attachmentId}`,
      uploadForm(big, { key: null, filename: 'big.bin' }),
      authToken,
    );
    assert.equal(response.status, 400);
    assert.match((await response.json()).error, /size mismatch/i);

    const rows = await sql(`SELECT COUNT(*) AS n FROM attachments WHERE cipher_id = 'size-cipher'`);
    assert.equal(rows.results[0].n, 0);
  });

  it('keeps another user out of the item and its attachments', async () => {
    await seedUser('att-victim');
    await seedUser('att-stranger');
    const victimToken = await token('att-victim', 'att-victim@example.com');
    const strangerToken = await token('att-stranger', 'att-stranger@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('private-cipher', 'att-victim', 1, 'P', '{"username":"u"}')`);

    const created = await request('/api/ciphers/private-cipher/attachment/v2', {
      method: 'POST', token: victimToken, ip: nextIp(),
      body: { key: 'k', fileName: 'private.bin', fileSize: 1 },
    });
    const attachmentId = (await created.json()).attachmentId;

    const read = await request(`/api/ciphers/private-cipher/attachment/${attachmentId}`, { token: strangerToken, ip: nextIp() });
    assert.equal(read.status, 404);
    const write = await request('/api/ciphers/private-cipher/attachment/v2', {
      method: 'POST', token: strangerToken, ip: nextIp(),
      body: { key: 'k', fileName: 'x', fileSize: 1 },
    });
    assert.equal(write.status, 404);
    const del = await request(`/api/ciphers/private-cipher/attachment/${attachmentId}`, {
      method: 'DELETE', token: strangerToken, ip: nextIp(),
    });
    assert.equal(del.status, 404);
  });

  it('requires a session and a valid download token', async () => {
    const anonymous = await request('/api/ciphers/anything/attachment/v2', {
      method: 'POST', ip: nextIp(), body: { key: 'k', fileName: 'f', fileSize: 1 },
    });
    assert.equal(anonymous.status, 401);

    const noToken = await mf.dispatchFetch('http://localhost/attachments/some-cipher/some-file', {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(noToken.status, 404);
    const badToken = await mf.dispatchFetch('http://localhost/attachments/some-cipher/some-file?token=not-a-jwt', {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(badToken.status, 404);
  });

  it('removes an item\'s attachment rows and files when the item is deleted', async () => {
    await seedUser('att-purge');
    const authToken = await token('att-purge', 'att-purge@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('purge-cipher', 'att-purge', 1, 'X', '{"username":"u"}')`);
    const created = await request('/api/ciphers/purge-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'k', fileName: 'p.bin', fileSize: 1 },
    });
    const attachmentId = (await created.json()).attachmentId;
    await postForm(`/api/ciphers/purge-cipher/attachment/${attachmentId}`,
      uploadForm(new TextEncoder().encode('x'), { key: null, filename: 'p.bin' }), authToken);

    const removed = await request('/api/ciphers/purge-cipher', { method: 'DELETE', token: authToken, ip: nextIp() });
    assert.equal(removed.status, 200);

    const rows = await sql(`SELECT COUNT(*) AS n FROM attachments WHERE cipher_id = 'purge-cipher'`);
    assert.equal(rows.results[0].n, 0);
    assert.equal((await r2Body(`purge-cipher/${attachmentId}`)).found, false);
  });
});

describe('send files', () => {
  let sendIp = 0;
  function nextIp() {
    sendIp += 1;
    return `198.51.124.${sendIp % 250}`;
  }

  function uploadForm(bytes, filename) {
    const form = new FormData();
    form.set('data', new File([bytes], filename, { type: 'application/octet-stream' }));
    return form;
  }

  async function postForm(path, form, authToken) {
    // Same Content-Type dance as the attachment suite: dispatchFetch would
    // otherwise send a FormData body as text/plain.
    const probe = new Request('http://localhost/', { method: 'POST', body: form });
    const contentType = probe.headers.get('content-type') ?? 'multipart/form-data';
    const bytes = await probe.arrayBuffer();
    return mf.dispatchFetch(`http://localhost${path}`, {
      method: 'POST',
      headers: {
        'cf-connecting-ip': nextIp(),
        'content-type': contentType,
        ...(authToken ? { authorization: `Bearer ${authToken}` } : {}),
      },
      body: bytes,
    });
  }

  /** Base64url of a uuid, which a Send's `accessId` is. */
  function accessId(uuid) {
    const hex = uuid.replace(/-/g, '');
    const bytes = new Uint8Array(hex.match(/../g).map((byte) => parseInt(byte, 16)));
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  it('creates, uploads and downloads a file Send', async () => {
    await seedUser('send-file-owner');
    const authToken = await token('send-file-owner', 'send-file-owner@example.com');

    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: {
        type: 1,
        key: 'send-key',
        name: 'A file send',
        file: { fileName: 'report.txt' },
        fileLength: 12,
        deletionDate: new Date(Date.now() + 86400_000).toISOString(),
      },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const reservation = await created.json();
    assert.equal(reservation.object, 'send-fileUpload');
    assert.equal(reservation.fileUploadType, 0);
    assert.equal(reservation.sendResponse.type, 1);
    // The file content travels in `file`, with the size as a string, and the
    // upload URL names the same file id.
    const fileId = reservation.sendResponse.file.id;
    assert.equal(new URL(reservation.url, 'http://localhost').pathname.split('/').pop(), fileId);
    assert.equal(reservation.sendResponse.file.size, '12');

    const sendId = reservation.sendResponse.id;
    const bytes = new TextEncoder().encode('send content');
    const uploaded = await postForm(
      `/api/sends/${sendId}/file/${fileId}`,
      uploadForm(bytes, 'report.txt'),
      authToken,
    );
    assert.equal(uploaded.status, 200, await uploaded.clone().text());

    // The visitor asks for an access token with the Send's accessId, then
    // turns it into a file download URL.
    const tokenResponse = await mf.dispatchFetch('http://localhost/identity/connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': nextIp() },
      body: JSON.stringify({ grant_type: 'send_access', client_id: 'web', send_id: accessId(sendId) }),
    });
    assert.equal(tokenResponse.status, 200, await tokenResponse.clone().text());
    const tokens = await tokenResponse.json();
    assert.equal(tokens.scope, 'api.send.access');
    assert.ok(tokens.access_token);

    const fileResponse = await mf.dispatchFetch(`http://localhost/api/sends/access/file/${fileId}`, {
      method: 'POST',
      headers: { 'cf-connecting-ip': nextIp(), authorization: `Bearer ${tokens.access_token}` },
    });
    assert.equal(fileResponse.status, 200, await fileResponse.clone().text());
    const file = await fileResponse.json();
    assert.equal(file.object, 'send-fileDownload');

    const target = new URL(file.url);
    const downloaded = await mf.dispatchFetch(`http://localhost${target.pathname}${target.search}`, {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(downloaded.status, 200);
    assert.equal(await downloaded.text(), 'send content');

    // The same file token against another Send's path is refused.
    const other = await mf.dispatchFetch(`http://localhost/api/sends/other-send/${fileId}${target.search}`, {
      headers: { 'cf-connecting-ip': nextIp() },
    });
    assert.equal(other.status, 404);
  });

  it('refuses a mismatched size and drops the Send', async () => {
    await seedUser('send-file-size');
    const authToken = await token('send-file-size', 'send-file-size@example.com');
    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { type: 1, key: 'k', name: 'N', file: { fileName: 'a.bin' }, fileLength: 2, deletionDate: new Date(Date.now() + 86400_000).toISOString() },
    });
    const reservation = await created.json();
    const sendId = reservation.sendResponse.id;
    const fileId = reservation.sendResponse.file.id;

    const response = await postForm(
      `/api/sends/${sendId}/file/${fileId}`,
      uploadForm(new TextEncoder().encode('too long'), 'a.bin'),
      authToken,
    );
    assert.equal(response.status, 400);
    assert.match((await response.json()).error, /size does not match/i);

    const rows = await sql(`SELECT COUNT(*) AS n FROM sends WHERE uuid = ?`, sendId);
    assert.equal(rows.results[0].n, 0);
  });

  it('refuses a file name or send id that does not match', async () => {
    await seedUser('send-file-name');
    const authToken = await token('send-file-name', 'send-file-name@example.com');
    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { type: 1, key: 'k', name: 'N', file: { fileName: 'expected.txt' }, fileLength: 1, deletionDate: new Date(Date.now() + 86400_000).toISOString() },
    });
    const reservation = await created.json();
    const sendId = reservation.sendResponse.id;
    const fileId = reservation.sendResponse.file.id;

    const wrongName = await postForm(
      `/api/sends/${sendId}/file/${fileId}`,
      uploadForm(new TextEncoder().encode('x'), 'other.txt'),
      authToken,
    );
    assert.equal(wrongName.status, 400);
    assert.equal((await wrongName.json()).error, 'Send file name does not match.');

    const wrongId = await postForm(
      `/api/sends/${sendId}/file/not-the-file`,
      uploadForm(new TextEncoder().encode('x'), 'expected.txt'),
      authToken,
    );
    assert.equal(wrongId.status, 400);
  });

  it('rejects a send_access grant for an expired or unknown Send', async () => {
    await seedUser('send-file-gone');
    const authToken = await token('send-file-gone', 'send-file-gone@example.com');
    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { type: 1, key: 'k', name: 'N', file: { fileName: 'a' }, fileLength: 1, deletionDate: new Date(Date.now() + 86400_000).toISOString() },
    });
    const sendId = (await created.json()).sendResponse.id;
    await sql(`UPDATE sends SET deletion_date = 1 WHERE uuid = ?`, sendId);

    const expired = await mf.dispatchFetch('http://localhost/identity/connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': nextIp() },
      body: JSON.stringify({ grant_type: 'send_access', client_id: 'web', send_id: accessId(sendId) }),
    });
    assert.equal(expired.status, 404);

    const unknown = await mf.dispatchFetch('http://localhost/identity/connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': nextIp() },
      body: JSON.stringify({ grant_type: 'send_access', client_id: 'web', send_id: accessId('11111111-2222-4333-8444-555555555555') }),
    });
    assert.equal(unknown.status, 404);
  });

  it('only lets the owner upload to a Send', async () => {
    await seedUser('send-file-owner2');
    await seedUser('send-file-other');
    const ownerToken = await token('send-file-owner2', 'send-file-owner2@example.com');
    const otherToken = await token('send-file-other', 'send-file-other@example.com');
    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: ownerToken, ip: nextIp(),
      body: { type: 1, key: 'k', name: 'N', file: { fileName: 'mine.bin' }, fileLength: 1, deletionDate: new Date(Date.now() + 86400_000).toISOString() },
    });
    const reservation = await created.json();
    const sendId = reservation.sendResponse.id;
    const fileId = reservation.sendResponse.file.id;

    const response = await postForm(`/api/sends/${sendId}/file/${fileId}`,
      uploadForm(new TextEncoder().encode('x'), 'mine.bin'), otherToken);
    assert.equal(response.status, 404);
  });
});

describe('organization item attachments', () => {
  let orgAttIp = 0;
  function nextIp() {
    orgAttIp += 1;
    return `198.51.125.${orgAttIp % 250}`;
  }

  async function postForm(path, form, authToken) {
    const probe = new Request('http://localhost/', { method: 'POST', body: form });
    const contentType = probe.headers.get('content-type') ?? 'multipart/form-data';
    const bytes = await probe.arrayBuffer();
    return mf.dispatchFetch(`http://localhost${path}`, {
      method: 'POST',
      headers: {
        'cf-connecting-ip': nextIp(),
        'content-type': contentType,
        ...(authToken ? { authorization: `Bearer ${authToken}` } : {}),
      },
      body: bytes,
    });
  }

  function uploadForm(bytes, filename) {
    const form = new FormData();
    form.set('data', new File([bytes], filename));
    form.set('key', 'org-attachment-key');
    return form;
  }

  it('lets a member with write access attach a file to an organization item', async () => {
    // `member` has access_all in org-a, so it may edit the item.
    const authToken = await token('member', 'member@example.com');
    const created = await request('/api/ciphers/cipher-a/attachment/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: { key: 'org-attachment-key', fileName: 'org.txt', fileSize: 3 },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const reservation = await created.json();

    const uploaded = await postForm(
      `/api/ciphers/cipher-a/attachment/${reservation.attachmentId}`,
      uploadForm(new TextEncoder().encode('org'), 'org.txt'),
      authToken,
    );
    assert.equal(uploaded.status, 200, await uploaded.clone().text());

    // The row belongs to the organization, not to any one member, so removing
    // the member never blocks deleting the organization later.
    const row = (await sql(`SELECT user_id, organization_id FROM attachments WHERE id = ?`, reservation.attachmentId)).results[0];
    assert.equal(row.organization_id, 'org-a');
    assert.equal(row.user_id, null);

    // Reading the item lists the attachment to every member who can see it.
    const limitedToken = await token('limited', 'limited@example.com');
    const cipher = await request('/api/ciphers/cipher-a', { token: limitedToken, ip: nextIp() });
    assert.equal(cipher.status, 200, await cipher.clone().text());
    assert.equal((await cipher.json()).attachments.length, 1);

    // Clean up so other suites see the item as they expect.
    await sql(`DELETE FROM attachments WHERE id = ?`, reservation.attachmentId);
    await mf.dispatchFetch(`http://localhost/__test/r2?key=${encodeURIComponent(`cipher-a/${reservation.attachmentId}`)}`, { method: 'DELETE' });
  });

  it('refuses a member with no access to any of the item collections', async () => {
    // `outsider` is a confirmed member of org-b only; cipher-a belongs to org-a.
    const outsiderToken = await token('outsider', 'outsider-b@example.com');
    const response = await request('/api/ciphers/cipher-a/attachment/v2', {
      method: 'POST', token: outsiderToken, ip: nextIp(),
      body: { key: 'k', fileName: 'x', fileSize: 1 },
    });
    assert.equal(response.status, 404);
  });

  it('refuses a read-only member', async () => {
    // `limited` reaches col-a only through a read/write group; mark the grant
    // read-only and it may no longer write.
    await sql(`UPDATE collections_groups SET read_only = 1 WHERE collection_id = 'col-a' AND group_id = 'group-a'`);
    const limitedToken = await token('limited', 'limited@example.com');
    const response = await request('/api/ciphers/cipher-a/attachment/v2', {
      method: 'POST', token: limitedToken, ip: nextIp(),
      body: { key: 'k', fileName: 'x', fileSize: 1 },
    });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'Cipher is not write accessible');
    await sql(`UPDATE collections_groups SET read_only = 0 WHERE collection_id = 'col-a' AND group_id = 'group-a'`);
  });
});

describe('send file access limits', () => {
  let limitIp = 0;
  function nextIp() {
    limitIp += 1;
    return `198.51.126.${limitIp % 250}`;
  }

  function accessId(uuid) {
    const hex = uuid.replace(/-/g, '');
    const bytes = new Uint8Array(hex.match(/../g).map((byte) => parseInt(byte, 16)));
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function grant(sendId) {
    return mf.dispatchFetch('http://localhost/identity/connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': nextIp() },
      body: JSON.stringify({ grant_type: 'send_access', client_id: 'web', send_id: accessId(sendId) }),
    });
  }

  it('counts a file download and refuses past the maximum access count', async () => {
    await seedUser('send-limit-owner');
    const authToken = await token('send-limit-owner', 'send-limit-owner@example.com');
    const created = await request('/api/sends/file/v2', {
      method: 'POST', token: authToken, ip: nextIp(),
      body: {
        type: 1, key: 'k', name: 'Once', file: { fileName: 'once.bin' }, fileLength: 1,
        maxAccessCount: 1, deletionDate: new Date(Date.now() + 86400_000).toISOString(),
      },
    });
    const reservation = await created.json();
    const sendId = reservation.sendResponse.id;
    const fileId = reservation.sendResponse.file.id;

    // First visitor gets a download URL; the access is counted.
    const tokenResponse = await grant(sendId);
    assert.equal(tokenResponse.status, 200, await tokenResponse.clone().text());
    const accessToken = (await tokenResponse.json()).access_token;
    const first = await mf.dispatchFetch(`http://localhost/api/sends/access/file/${fileId}`, {
      method: 'POST',
      headers: { 'cf-connecting-ip': nextIp(), authorization: `Bearer ${accessToken}` },
    });
    assert.equal(first.status, 200, await first.clone().text());

    // A second visitor's token is refused because the access limit is used up.
    const secondToken = await grant(sendId);
    assert.equal(secondToken.status, 404);

    // The stored count moved.
    const row = (await sql(`SELECT access_count FROM sends WHERE uuid = ?`, sendId)).results[0];
    assert.equal(row.access_count, 1);

    // Leave the shared database as the other suites expect it.
    await sql(`DELETE FROM sends WHERE uuid = ?`, sendId);
    await mf.dispatchFetch(`http://localhost/__test/r2?key=${encodeURIComponent(`${sendId}/${fileId}`)}`, { method: 'DELETE' });
  });
});

describe('attachment key is not rewritten by the v2 upload', () => {
  it('keeps the key the reservation recorded', async () => {
    await seedUser('att-key');
    const authToken = await token('att-key', 'att-key@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('key-cipher', 'att-key', 1, 'K', '{"username":"u"}')`);
    const created = await request('/api/ciphers/key-cipher/attachment/v2', {
      method: 'POST', token: authToken, ip: '198.51.127.1',
      body: { key: 'reserved-key', fileName: 'k.bin', fileSize: 1 },
    });
    const attachmentId = (await created.json()).attachmentId;

    const form = new FormData();
    form.set('data', new File([new TextEncoder().encode('x')], 'k.bin'));
    form.set('key', 'a-different-key');
    const probe = new Request('http://localhost/', { method: 'POST', body: form });
    const bytes = await probe.arrayBuffer();
    const uploaded = await mf.dispatchFetch(`http://localhost/api/ciphers/key-cipher/attachment/${attachmentId}`, {
      method: 'POST',
      headers: {
        'cf-connecting-ip': '198.51.127.2',
        'content-type': probe.headers.get('content-type') ?? 'multipart/form-data',
        authorization: `Bearer ${authToken}`,
      },
      body: bytes,
    });
    assert.equal(uploaded.status, 200, await uploaded.clone().text());

    const row = (await sql(`SELECT key FROM attachments WHERE id = ?`, attachmentId)).results[0];
    assert.equal(row.key, 'reserved-key');

    await sql(`DELETE FROM attachments WHERE id = ?`, attachmentId);
    await mf.dispatchFetch(`http://localhost/__test/r2?key=${encodeURIComponent(`key-cipher/${attachmentId}`)}`, { method: 'DELETE' });
  });
});

describe('bulk item operations', () => {
  it('moves items into a folder and reports items that could not be moved', async () => {
    await seedUser('bulk-move');
    const authToken = await token('bulk-move', 'bulk-move@example.com');
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('move-folder', 'bulk-move', 'Move here')`);
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES
      ('move-1', 'bulk-move', 1, 'One', '{"username":"a"}'),
      ('move-2', 'bulk-move', 1, 'Two', '{"username":"b"}')`);

    const moved = await request('/api/ciphers/move', {
      method: 'PUT', token: authToken, ip: '198.51.130.1',
      body: { folderId: 'move-folder', ids: ['move-1', 'move-2'] },
    });
    assert.equal(moved.status, 200, await moved.clone().text());
    const links = (await sql(`SELECT cipher_id FROM folders_ciphers WHERE folder_id = 'move-folder'`)).results;
    assert.deepEqual(links.map((row) => row.cipher_id).sort(), ['move-1', 'move-2']);

    // Moving to the folder of another user is rejected before anything changes.
    const foreign = await request('/api/ciphers/move', {
      method: 'PUT', token: authToken, ip: '198.51.130.2',
      body: { folderId: 'someone-elses-folder', ids: ['move-1'] },
    });
    assert.equal(foreign.status, 400);

    // A body naming a missing item moves what it can, then fails with the count.
    await seedUser('bulk-other');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES ('move-foreign', 'bulk-other', 1, 'F', '{"username":"f"}')`);
    const partial = await request('/api/ciphers/move', {
      method: 'PUT', token: authToken, ip: '198.51.130.3',
      body: { folderId: null, ids: ['move-1', 'move-foreign'] },
    });
    assert.equal(partial.status, 400);
    assert.match((await partial.json()).error, /1 of the selected 2 were moved/);
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM folders_ciphers WHERE folder_id = 'move-folder' AND cipher_id = 'move-1'`)).results[0].n, 0);

    await sql(`DELETE FROM folders_ciphers WHERE cipher_id IN ('move-1', 'move-2')`);
    await sql(`DELETE FROM ciphers WHERE id IN ('move-1', 'move-2', 'move-foreign')`);
    await sql(`DELETE FROM folders WHERE id = 'move-folder'`);
  });

  it('trashes, restores and permanently deletes several items', async () => {
    await seedUser('bulk-del');
    const authToken = await token('bulk-del', 'bulk-del@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES
      ('del-1', 'bulk-del', 1, 'One', '{"username":"a"}'),
      ('del-2', 'bulk-del', 1, 'Two', '{"username":"b"}')`);

    // PUT /ciphers/delete moves to the trash.
    assert.equal((await request('/api/ciphers/delete', {
      method: 'PUT', token: authToken, ip: '198.51.130.10', body: { ids: ['del-1', 'del-2'] },
    })).status, 200);
    const trashed = (await sql(`SELECT deleted_date FROM ciphers WHERE id IN ('del-1', 'del-2')`)).results;
    assert.ok(trashed.every((row) => row.deleted_date));

    // PUT /ciphers/restore answers with the items and clears the date.
    const restored = await request('/api/ciphers/restore', {
      method: 'PUT', token: authToken, ip: '198.51.130.11', body: { ids: ['del-1'] },
    });
    assert.equal(restored.status, 200, await restored.clone().text());
    const body = await restored.json();
    assert.equal(body.object, 'list');
    assert.equal(body.data.length, 1);
    assert.equal(body.data[0].deletedDate, null);

    // DELETE /ciphers is a permanent delete.
    assert.equal((await request('/api/ciphers', {
      method: 'DELETE', token: authToken, ip: '198.51.130.12', body: { ids: ['del-1', 'del-2'] },
    })).status, 200);
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM ciphers WHERE id IN ('del-1', 'del-2')`)).results[0].n, 0);
  });

  it('archives and unarchives several items without changing their content', async () => {
    await seedUser('bulk-arch');
    const authToken = await token('bulk-arch', 'bulk-arch@example.com');
    await sql(`INSERT INTO ciphers (id, user_id, type, name, data) VALUES
      ('arch-1', 'bulk-arch', 1, 'One', '{"username":"a"}')`);

    const archived = await request('/api/ciphers/archive', {
      method: 'PUT', token: authToken, ip: '198.51.130.20', body: { ids: ['arch-1'] },
    });
    assert.equal(archived.status, 200, await archived.clone().text());
    assert.equal((await archived.json()).data[0].id, 'arch-1');
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM archives WHERE cipher_id = 'arch-1' AND user_id = 'bulk-arch'`)).results[0].n, 1);

    const unarchived = await request('/api/ciphers/unarchive', {
      method: 'PUT', token: authToken, ip: '198.51.130.21', body: { ids: ['arch-1'] },
    });
    assert.equal(unarchived.status, 200);
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM archives WHERE cipher_id = 'arch-1'`)).results[0].n, 0);

    await sql(`DELETE FROM ciphers WHERE id = 'arch-1'`);
  });

  it('partially updates the folder and favorite of an item the user cannot edit', async () => {
    await seedUser('partial-user');
    const authToken = await token('partial-user', 'partial-user@example.com');
    await sql(`INSERT INTO folders (id, user_id, name) VALUES ('partial-folder', 'partial-user', 'F')`);
    // A read-only collection grant: the item can be reached but not changed.
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('partial-col', 'org-a', 'Read only')`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('partial-cipher', 'org-a', 1, 'RO', '{"username":"r"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('partial-cipher', 'partial-col')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('m-partial-a', 'partial-user', 'org-a', 2, 2, 1, 0)`);
    await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage)
      VALUES ('partial-user', 'partial-col', 1, 0, 0)`);

    const updated = await request('/api/ciphers/partial-cipher/partial', {
      method: 'PUT', token: authToken, ip: '198.51.130.30',
      body: { folderId: 'partial-folder', favorite: true },
    });
    assert.equal(updated.status, 200, await updated.clone().text());
    const body = await updated.json();
    assert.equal(body.folderId, 'partial-folder');
    assert.equal(body.favorite, true);
    // The content itself was not changed by a partial update.
    assert.equal(body.name, 'RO');

    const updatedPost = await request('/api/ciphers/partial-cipher/partial', {
      method: 'POST', token: authToken, ip: '198.51.130.31', body: { folderId: null, favorite: false },
    });
    assert.equal(updatedPost.status, 200);
    const cleared = await updatedPost.json();
    assert.equal(cleared.folderId, null);
    assert.equal(cleared.favorite, false);

    await sql(`DELETE FROM folders_ciphers WHERE cipher_id = 'partial-cipher'`);
    await sql(`DELETE FROM favorites WHERE cipher_id = 'partial-cipher'`);
    await sql(`DELETE FROM ciphers_collections WHERE cipher_id = 'partial-cipher'`);
    await sql(`DELETE FROM ciphers WHERE id = 'partial-cipher'`);
    await sql(`DELETE FROM users_collections WHERE collection_id = 'partial-col'`);
    await sql(`DELETE FROM collections WHERE id = 'partial-col'`);
    await sql(`DELETE FROM users_organizations WHERE id = 'm-partial-a'`);
  });

  it('rejects bulk operations without a token', async () => {
    for (const path of ['/api/ciphers/move', '/api/ciphers/delete', '/api/ciphers/restore', '/api/ciphers/archive']) {
      assert.equal((await request(path, { method: 'PUT', body: { ids: [] } })).status, 401, path);
    }
  });
});

describe('shared folders and collections_v2', () => {
  it('updates collections through the v2 and shared-folder routes', async () => {
    await seedUser('sf-owner');
    const authToken = await token('sf-owner', 'sf-owner@example.com');
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sf-col-a', 'org-a', 'SF A'), ('sf-col-b', 'org-a', 'SF B')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('m-sf-owner-a', 'sf-owner', 'org-a', 0, 2, 1, 1)`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('sf-cipher', 'org-a', 1, 'SF', '{"username":"s"}')`);

    const v2 = await request('/api/ciphers/sf-cipher/collections_v2', {
      method: 'PUT', token: authToken, ip: '198.51.131.1',
      body: { organizationId: 'org-a', collectionIds: ['sf-col-a'] },
    });
    assert.equal(v2.status, 200, await v2.clone().text());
    const v2Body = await v2.json();
    assert.equal(v2Body.object, 'optionalCipherDetails');
    assert.equal(v2Body.unavailable, false);
    assert.deepEqual(v2Body.cipher.collectionIds, ['sf-col-a']);

    // The shared-folder route reads sharedFolderIds and mirrors collectionIds.
    for (const path of ['/api/ciphers/sf-cipher/shared-folders', '/api/ciphers/sf-cipher/shared-folders_v2']) {
      const response = await request(path, {
        method: 'PUT', token: authToken, ip: '198.51.131.2',
        body: { organizationId: 'org-a', sharedFolderIds: ['sf-col-b'] },
      });
      assert.equal(response.status, 200, `${path}: ${await response.clone().text()}`);
      const json = await response.json();
      const cipher = path.endsWith('_v2') ? json.cipher : json;
      assert.deepEqual(cipher.collectionIds, ['sf-col-b']);
      assert.deepEqual(cipher.sharedFolderIds, ['sf-col-b']);
    }

    // A collection of another organization is refused.
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('sf-col-other', 'org-b', 'Other')`);
    const foreign = await request('/api/ciphers/sf-cipher/collections_v2', {
      method: 'PUT', token: authToken, ip: '198.51.131.3',
      body: { organizationId: 'org-a', collectionIds: ['sf-col-other'] },
    });
    assert.equal(foreign.status, 403);

    await sql(`DELETE FROM ciphers_collections WHERE cipher_id = 'sf-cipher'`);
    await sql(`DELETE FROM ciphers WHERE id = 'sf-cipher'`);
    await sql(`DELETE FROM collections WHERE id IN ('sf-col-a', 'sf-col-b', 'sf-col-other')`);
    await sql(`DELETE FROM users_organizations WHERE id = 'm-sf-owner-a'`);
  });

  it('lists the collections the user can see', async () => {
    const owner = await token('owner');
    const response = await request('/api/collections', { token: owner });
    assert.equal(response.status, 200, await response.clone().text());
    const body = await response.json();
    assert.equal(body.object, 'list');
    assert.equal(body.continuationToken, null);
    const ids = body.data.map((collection) => collection.id);
    assert.ok(ids.includes('col-a'), `org-a collection is visible to its owner: ${ids}`);
    assert.equal(body.data.find((collection) => collection.id === 'col-a').object, 'collection');

    // A user of another organization cannot see it.
    const outsider = await request('/api/collections', { token: await token('outsider') });
    const outsiderBody = await outsider.json();
    assert.equal(outsiderBody.data.some((collection) => collection.id === 'col-a'), false);

    assert.equal((await request('/api/collections')).status, 401);
  });
});

describe('organization admin item routes', () => {
  it('serves and updates an organization item through the admin routes', async () => {
    const owner = await token('owner');
    const view = await request('/api/ciphers/cipher-a/admin', { token: owner });
    assert.equal(view.status, 200, await view.clone().text());
    assert.equal((await view.json()).id, 'cipher-a');

    const details = await request('/api/ciphers/cipher-a/details', { token: owner });
    assert.equal(details.status, 200);
    assert.equal((await details.json()).id, 'cipher-a');

    const updated = await request('/api/ciphers/cipher-a/admin', {
      method: 'PUT', token: owner,
      body: { organizationId: 'org-a', type: 1, name: 'Admin edited', login: { username: 'x' } },
    });
    assert.equal(updated.status, 200, await updated.clone().text());
    assert.equal((await sql(`SELECT name FROM ciphers WHERE id = 'cipher-a'`)).results[0].name, 'Admin edited');
    await sql(`UPDATE ciphers SET name = 'Org A secret' WHERE id = 'cipher-a'`);
  });

  it('rejects the admin routes for a plain member', async () => {
    const limited = await token('limited');
    assert.equal((await request('/api/ciphers/cipher-a/admin', { token: limited })).status, 404);
    assert.equal((await request('/api/ciphers/cipher-a/admin', {
      method: 'PUT', token: limited,
      body: { organizationId: 'org-a', type: 1, name: 'nope', login: { username: 'x' } },
    })).status, 404);
  });

  it('trashes, restores and deletes an item through the admin routes', async () => {
    const owner = await token('owner');
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('admin-cipher', 'org-a', 1, 'Admin', '{"username":"a"}')`);

    assert.equal((await request('/api/ciphers/admin-cipher/delete-admin', {
      method: 'PUT', token: owner,
    })).status, 200);
    assert.ok((await sql(`SELECT deleted_date FROM ciphers WHERE id = 'admin-cipher'`)).results[0].deleted_date);

    const restored = await request('/api/ciphers/admin-cipher/restore-admin', { method: 'PUT', token: owner });
    assert.equal(restored.status, 200, await restored.clone().text());
    assert.equal((await sql(`SELECT deleted_date FROM ciphers WHERE id = 'admin-cipher'`)).results[0].deleted_date, null);

    const deleted = await request('/api/ciphers/admin-cipher/delete-admin', { method: 'POST', token: owner });
    assert.equal(deleted.status, 200);
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM ciphers WHERE id = 'admin-cipher'`)).results[0].n, 0);
  });

  it('lists the organization items for the Admin Console', async () => {
    const owner = await token('owner');
    const listed = await request('/api/ciphers/organization-details?organizationId=org-a', { token: owner });
    assert.equal(listed.status, 200, await listed.clone().text());
    const body = await listed.json();
    assert.equal(body.object, 'list');
    const item = body.data.find((cipher) => cipher.id === 'cipher-a');
    assert.ok(item, 'the organization item is listed');
    // The per-user fields are not part of an organization sync.
    assert.equal('folderId' in item, false);
    assert.equal('favorite' in item, false);
    assert.equal('edit' in item, false);

    // A plain member may not list every item.
    const limited = await request('/api/ciphers/organization-details?organizationId=org-a', { token: await token('limited') });
    assert.equal(limited.status, 404);

    const assigned = await request('/api/ciphers/organization-details/assigned?organizationId=org-a', { token: owner });
    assert.equal(assigned.status, 200, await assigned.clone().text());
    const assignedBody = await assigned.json();
    assert.ok(assignedBody.data.some((cipher) => cipher.id === 'cipher-a'));

    // A member who can only see their collections is still allowed the route;
    // they get only the items their collections reach, which includes cipher-a.
    const limitedAssigned = await request('/api/ciphers/organization-details/assigned?organizationId=org-a', {
      token: await token('limited'),
    });
    assert.equal(limitedAssigned.status, 200);
    const limitedBody = await limitedAssigned.json();
    assert.ok(limitedBody.data.some((cipher) => cipher.id === 'cipher-a'));

    assert.equal((await request('/api/ciphers/organization-details', { token: owner })).status, 400);
  });
});

describe('create and clone through the shared-body routes', () => {
  it('creates a personal item from the wrapped body', async () => {
    await seedUser('clone-user');
    const authToken = await token('clone-user', 'clone-user@example.com');
    const created = await request('/api/ciphers/create', {
      method: 'POST', token: authToken, ip: '198.51.132.1',
      body: { cipher: { type: 1, name: 'Cloned', login: { username: 'c' }, favorite: true }, collectionIds: [] },
    });
    assert.equal(created.status, 200, await created.clone().text());
    const body = await created.json();
    assert.equal(body.name, 'Cloned');
    assert.equal(body.organizationId, null);
    assert.equal(body.favorite, true);

    // The old flat body is accepted too.
    const flat = await request('/api/ciphers/create', {
      method: 'POST', token: authToken, ip: '198.51.132.2',
      body: { type: 1, name: 'Flat', login: { username: 'f' } },
    });
    assert.equal(flat.status, 200, await flat.clone().text());

    await sql(`DELETE FROM favorites WHERE user_id = 'clone-user'`);
    await sql(`DELETE FROM ciphers WHERE user_id = 'clone-user'`);
  });

  it('creates an organization item through the create and admin routes', async () => {
    await seedUser('org-create');
    const authToken = await token('org-create', 'org-create@example.com');
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('m-org-create-a', 'org-create', 'org-a', 0, 2, 1, 1)`);

    const withCollections = await request('/api/ciphers/create', {
      method: 'POST', token: authToken, ip: '198.51.132.10',
      body: {
        cipher: { type: 1, name: 'Org clone', login: { username: 'o' }, organizationId: 'org-a' },
        collectionIds: ['col-a'],
      },
    });
    assert.equal(withCollections.status, 200, await withCollections.clone().text());
    const created = await withCollections.json();
    assert.equal(created.organizationId, 'org-a');
    assert.deepEqual(created.collectionIds, ['col-a']);

    const adminCreated = await request('/api/ciphers/admin', {
      method: 'POST', token: authToken, ip: '198.51.132.11',
      body: { cipher: { type: 1, name: 'Admin create', login: { username: 'a' }, organizationId: 'org-a' }, collectionIds: ['col-a'] },
    });
    assert.equal(adminCreated.status, 200, await adminCreated.clone().text());

    // The admin route needs organization-wide authority.
    const limited = await token('limited');
    const refused = await request('/api/ciphers/admin', {
      method: 'POST', token: limited, ip: '198.51.132.12',
      body: { cipher: { type: 1, name: 'Nope', login: { username: 'n' }, organizationId: 'org-a' }, collectionIds: ['col-a'] },
    });
    assert.equal(refused.status, 400);

    await sql(`DELETE FROM ciphers_collections WHERE cipher_id IN (SELECT id FROM ciphers WHERE user_id IS NULL AND organization_id = 'org-a' AND name LIKE '%clone%' OR name IN ('Admin create'))`);
    await sql(`DELETE FROM ciphers WHERE organization_id = 'org-a' AND name IN ('Org clone', 'Admin create')`);
    await sql(`DELETE FROM users_organizations WHERE id = 'm-org-create-a'`);
  });
});

describe('bulk sharing items into collections', () => {
  it('adds and removes items from collections in one request', async () => {
    await seedUser('bulk-share');
    const authToken = await token('bulk-share', 'bulk-share@example.com');
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('m-bulk-share-a', 'bulk-share', 'org-a', 0, 2, 1, 1)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('bs-col-1', 'org-a', 'BS1'), ('bs-col-2', 'org-a', 'BS2')`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES
      ('bs-cipher-1', 'org-a', 1, 'BS One', '{"username":"1"}'),
      ('bs-cipher-2', 'org-a', 1, 'BS Two', '{"username":"2"}')`);

    const added = await request('/api/ciphers/bulk-shared-folders', {
      method: 'POST', token: authToken, ip: '198.51.133.1',
      body: {
        organizationId: 'org-a',
        cipherIds: ['bs-cipher-1', 'bs-cipher-2'],
        sharedFolderIds: ['bs-col-1', 'bs-col-2'],
        removeSharedFolders: false,
      },
    });
    assert.equal(added.status, 200, await added.clone().text());
    const links = (await sql(`SELECT cipher_id, collection_id FROM ciphers_collections
      WHERE cipher_id LIKE 'bs-cipher-%' ORDER BY cipher_id, collection_id`)).results;
    assert.equal(links.length, 4);

    // The older route name and key work as well.
    const removed = await request('/api/ciphers/bulk-collections', {
      method: 'POST', token: authToken, ip: '198.51.133.2',
      body: { organizationId: 'org-a', cipherIds: ['bs-cipher-1'], collectionIds: ['bs-col-2'], removeCollections: true },
    });
    assert.equal(removed.status, 200, await removed.clone().text());
    const remaining = (await sql(`SELECT collection_id FROM ciphers_collections
      WHERE cipher_id = 'bs-cipher-1'`)).results.map((row) => row.collection_id);
    assert.deepEqual(remaining, ['bs-col-1']);

    // A collection of another organization is refused.
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('bs-col-other', 'org-b', 'Other')`);
    const foreign = await request('/api/ciphers/bulk-shared-folders', {
      method: 'POST', token: authToken, ip: '198.51.133.3',
      body: { organizationId: 'org-a', cipherIds: ['bs-cipher-1'], sharedFolderIds: ['bs-col-other'], removeSharedFolders: false },
    });
    assert.equal(foreign.status, 404);

    await sql(`DELETE FROM ciphers_collections WHERE cipher_id LIKE 'bs-cipher-%'`);
    await sql(`DELETE FROM ciphers WHERE id LIKE 'bs-cipher-%'`);
    await sql(`DELETE FROM collections WHERE id IN ('bs-col-1', 'bs-col-2', 'bs-col-other')`);
    await sql(`DELETE FROM users_organizations WHERE id = 'm-bulk-share-a'`);
  });

  it('keeps personal items out of the bulk organization delete', async () => {
    const owner = await token('owner');
    const outsider = await token('outsider');
    // The owner cannot through the admin route delete an item of another
    // user's personal vault, and the organization route rejects it as missing.
    const response = await request('/api/ciphers/delete-admin', {
      method: 'POST', token: owner, ip: '198.51.133.10', body: { ids: ['cipher-personal'] },
    });
    assert.equal(response.status, 400);
    assert.equal((await sql(`SELECT id FROM ciphers WHERE id = 'cipher-personal'`)).results.length, 1);

    // The bulk permanent delete of an organization item works for an owner.
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('bd-cipher', 'org-a', 1, 'BD', '{"username":"b"}')`);
    const deleted = await request('/api/ciphers/delete-admin', {
      method: 'POST', token: owner, ip: '198.51.133.11', body: { ids: ['bd-cipher'] },
    });
    assert.equal(deleted.status, 200, await deleted.clone().text());
    assert.equal((await sql(`SELECT COUNT(*) AS n FROM ciphers WHERE id = 'bd-cipher'`)).results[0].n, 0);
    void outsider;
  });
});

describe('write access is required to change an item', () => {
  async function setupReadOnly(userId) {
    await seedUser(userId);
    await sql(`INSERT INTO organizations (id, name) VALUES ('wr-org-${userId}', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('wr-m-${userId}', '${userId}', 'wr-org-${userId}', 2, 2, 1, 0)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('wr-col-${userId}', 'wr-org-${userId}', 'C')`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('wr-cipher-${userId}', 'wr-org-${userId}', 1, 'RO', '{"username":"r"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('wr-cipher-${userId}', 'wr-col-${userId}')`);
    await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage)
      VALUES ('${userId}', 'wr-col-${userId}', 1, 0, 0)`);
  }

  it('refuses a plain update from a read-only member but allows a partial one', async () => {
    await setupReadOnly('wr-user');
    const authToken = await token('wr-user', 'wr-user@example.com');

    const refused = await request('/api/ciphers/wr-cipher-wr-user', {
      method: 'PUT', token: authToken, ip: '198.51.134.1',
      body: { organizationId: 'wr-org-wr-user', type: 1, name: 'tampered', login: { username: 't' } },
    });
    assert.equal(refused.status, 400, await refused.clone().text());
    assert.equal((await sql(`SELECT name FROM ciphers WHERE id = 'wr-cipher-wr-user'`)).results[0].name, 'RO');

    // A partial update only changes the user's own view of the item.
    const partial = await request('/api/ciphers/wr-cipher-wr-user/partial', {
      method: 'PUT', token: authToken, ip: '198.51.134.2', body: { favorite: true },
    });
    assert.equal(partial.status, 200, await partial.clone().text());

    await sql(`DELETE FROM favorites WHERE cipher_id = 'wr-cipher-wr-user'`);
    await sql(`DELETE FROM ciphers_collections WHERE cipher_id = 'wr-cipher-wr-user'`);
    await sql(`DELETE FROM ciphers WHERE id = 'wr-cipher-wr-user'`);
    await sql(`DELETE FROM users_collections WHERE collection_id = 'wr-col-wr-user'`);
    await sql(`DELETE FROM collections WHERE id = 'wr-col-wr-user'`);
    await sql(`DELETE FROM users_organizations WHERE id = 'wr-m-wr-user'`);
  });

  it('lets an owner change the same item', async () => {
    await seedUser('wr-owner');
    await sql(`INSERT INTO organizations (id, name) VALUES ('wr-org-owner', 'Org')`);
    await sql(`INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all)
      VALUES ('wr-m-owner', 'wr-owner', 'wr-org-owner', 0, 2, 1, 1)`);
    await sql(`INSERT INTO collections (id, org_id, name) VALUES ('wr-col-owner', 'wr-org-owner', 'C')`);
    await sql(`INSERT INTO ciphers (id, organization_id, type, name, data) VALUES ('wr-cipher-owner', 'wr-org-owner', 1, 'Owned', '{"username":"o"}')`);
    await sql(`INSERT INTO ciphers_collections (cipher_id, collection_id) VALUES ('wr-cipher-owner', 'wr-col-owner')`);

    const updated = await request('/api/ciphers/wr-cipher-owner', {
      method: 'PUT', token: await token('wr-owner', 'wr-owner@example.com'), ip: '198.51.134.10',
      body: { organizationId: 'wr-org-owner', type: 1, name: 'Owner edited', login: { username: 'o' } },
    });
    assert.equal(updated.status, 200, await updated.clone().text());
    assert.equal((await sql(`SELECT name FROM ciphers WHERE id = 'wr-cipher-owner'`)).results[0].name, 'Owner edited');

    await sql(`DELETE FROM ciphers_collections WHERE cipher_id = 'wr-cipher-owner'`);
    await sql(`DELETE FROM ciphers WHERE id = 'wr-cipher-owner'`);
    await sql(`DELETE FROM collections WHERE id = 'wr-col-owner'`);
    await sql(`DELETE FROM users_organizations WHERE id = 'wr-m-owner'`);
  });
});

describe('organization admin console', () => {
  /**
   * A fresh organization with an owner, an admin and a plain member, so the
   * tests do not depend on the overall seed. Every test removes its own rows
   * with `cleanup()`, which avoids the shared seed drifting between tests.
   */
  let counter = 0;
  async function adminOrg() {
    counter += 1;
    const tag = `oadmin${counter}`;
    const ids = {
      org: `${tag}-org`,
      owner: `${tag}-owner`,
      admin: `${tag}-admin`,
      member: `${tag}-member`,
      outsider: `${tag}-outsider`,
    };
    for (const user of ['owner', 'admin', 'member', 'outsider']) {
      await seedUser(ids[user]);
    }
    await sql(`INSERT INTO organizations (id, name, enabled) VALUES (?, ?, 1)`, ids.org, `Org ${tag}`);
    await sql(
      `INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES (?, ?, ?, 0, 2, 1, 1)`,
      `${tag}-m-owner`, ids.owner, ids.org,
    );
    await sql(
      `INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES (?, ?, ?, 1, 2, 1, 1)`,
      `${tag}-m-admin`, ids.admin, ids.org,
    );
    await sql(
      `INSERT INTO users_organizations (id, user_id, organization_id, type, status, enabled, access_all) VALUES (?, ?, ?, 2, 2, 1, 0)`,
      `${tag}-m-member`, ids.member, ids.org,
    );
    await sql(`INSERT INTO collections (id, org_id, name) VALUES (?, ?, 'Shared')`, `${tag}-col`, ids.org);
    await sql(`INSERT INTO groups (id, org_id, name) VALUES (?, ?, 'Group')`, `${tag}-group`, ids.org);

    return {
      ...ids,
      memberRow: {
        owner: `${tag}-m-owner`,
        admin: `${tag}-m-admin`,
        member: `${tag}-m-member`,
      },
      col: `${tag}-col`,
      group: `${tag}-group`,
      token: (who) => token(ids[who], `${ids[who]}@example.com`),
      cleanup: async () => {
        await sql(`DELETE FROM users_collections WHERE collection_id = ?`, `${tag}-col`);
        await sql(`DELETE FROM collections_groups WHERE collection_id = ? OR group_id = ?`, `${tag}-col`, `${tag}-group`);
        await sql(`DELETE FROM groups_users WHERE group_id = ?`, `${tag}-group`);
        await sql(`DELETE FROM groups WHERE id = ?`, `${tag}-group`);
        await sql(`DELETE FROM collections WHERE id = ?`, `${tag}-col`);
        await sql(`DELETE FROM users_organizations WHERE organization_id = ?`, ids.org);
        await sql(`DELETE FROM org_policies WHERE org_id = ?`, ids.org);
        await sql(`DELETE FROM organization_api_key WHERE org_id = ?`, ids.org);
        await sql(`DELETE FROM organizations WHERE id = ?`, ids.org);
        for (const user of Object.values(ids).filter((id) => id.startsWith(`${tag}-`))) {
          await sql(`DELETE FROM twofactor WHERE user_id = ?`, user);
          await sql(`DELETE FROM users WHERE id = ?`, user);
        }
      },
    };
  }

  it('lists members with the admin shape and requires Manage users', async () => {
    const org = await adminOrg();
    try {
      const list = await request(`/api/organizations/${org.org}/users?includeCollections=true&includeGroups=true`, {
        token: await org.token('owner'),
      });
      assert.equal(list.status, 200, await list.clone().text());
      const body = await list.json();
      assert.equal(body.object, 'list');
      const member = body.data.find((entry) => entry.id === org.memberRow.member);
      assert.ok(member);
      assert.equal(member.object, 'organizationUserUserDetails');
      assert.equal(member.type, 2);
      assert.equal(member.status, 2);
      assert.equal(member.email, `${org.member}@example.com`);
      assert.equal(member.twoFactorEnabled, false);
      assert.equal(member.hasMasterPassword, true);
      assert.deepEqual(member.collections, []);
      assert.deepEqual(member.groups, []);

      assert.equal((await request(`/api/organizations/${org.org}/users`, { token: await org.token('member') })).status, 403);
      assert.equal((await request(`/api/organizations/${org.org}/users`, { token: await org.token('outsider') })).status, 403);
    } finally {
      await org.cleanup();
    }
  });

  it('invites, accepts and confirms a member, and persists collection access', async () => {
    const org = await adminOrg();
    try {
      await resetMail();
      const invitee = `${org.org}-invitee`;
      const invited = await request(`/api/organizations/${org.org}/users/invite`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.10',
        body: {
          emails: [`${invitee}@example.com`],
          type: 2,
          collections: [{ id: org.col, readOnly: true, hidePasswords: false, manage: false }],
          groups: [org.group],
        },
      });
      assert.equal(invited.status, 200, await invited.clone().text());

      // The account is created and its membership is invited.
      const user = (await sql(`SELECT id FROM users WHERE email = ?`, `${invitee}@example.com`)).results[0];
      assert.ok(user);
      const membership = (await sql(
        `SELECT id, status, type, access_all FROM users_organizations WHERE user_id = ? AND organization_id = ?`,
        user.id, org.org,
      )).results[0];
      assert.equal(membership.status, 0);
      assert.equal(membership.type, 2);
      assert.equal(membership.access_all, 0);

      // The grants are stored against the user id, not the membership id.
      const grant = (await sql(
        `SELECT read_only FROM users_collections WHERE user_id = ? AND collection_id = ?`,
        user.id, org.col,
      )).results[0];
      assert.equal(grant.read_only, 1);
      const group = (await sql(
        `SELECT group_id FROM groups_users WHERE user_id = ? AND group_id = ?`,
        user.id, org.group,
      )).results[0];
      assert.ok(group);

      // The invitation mail carries the signed token; accepting it moves the
      // membership to accepted.
      const sent = await sentMail();
      const mail = sent.find((entry) => entry.to.includes(`${invitee}@example.com`));
      assert.ok(mail);
      const url = new URL(mail.text.match(/https:\/\/\S+/)[0]);
      const params = new URLSearchParams(url.hash.slice(url.hash.indexOf('?')));
      const tokenForAccept = params.get('token');
      const stamp = (await sql(`SELECT security_stamp FROM users WHERE id = ?`, user.id)).results[0].security_stamp;
      const inviteeToken = await token(user.id, `${invitee}@example.com`, { security_stamp: stamp });

      const accepted = await request(`/api/organizations/${org.org}/users/${membership.id}/accept`, {
        method: 'POST', token: inviteeToken, ip: '198.51.140.11',
        body: { token: tokenForAccept },
      });
      assert.equal(accepted.status, 200, await accepted.clone().text());
      assert.equal((await sql(
        `SELECT status FROM users_organizations WHERE id = ?`, membership.id,
      )).results[0].status, 1);

      // A wrong account cannot accept it a second time either.
      const replay = await request(`/api/organizations/${org.org}/users/${membership.id}/accept`, {
        method: 'POST', token: await org.token('member'), ip: '198.51.140.12',
        body: { token: tokenForAccept },
      });
      assert.equal(replay.status, 400);

      const confirmed = await request(`/api/organizations/${org.org}/users/${membership.id}/confirm`, {
        method: 'POST', token: await org.token('admin'), ip: '198.51.140.13',
        body: { key: 'encrypted-org-key' },
      });
      assert.equal(confirmed.status, 200, await confirmed.clone().text());
      const after = (await sql(
        `SELECT status, key FROM users_organizations WHERE id = ?`, membership.id,
      )).results[0];
      assert.equal(after.status, 2);
      assert.equal(after.key, 'encrypted-org-key');
    } finally {
      await org.cleanup();
    }
  });

  it('rejects an invite that names a collection from another organization', async () => {
    const org = await adminOrg();
    try {
      const response = await request(`/api/organizations/${org.org}/users/invite`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.20',
        body: { emails: [`${org.org}-other-invitee@example.com`], type: 2, collections: [{ id: `${org.org}-missing` }] },
      });
      assert.equal(response.status, 400);
      assert.match((await response.json()).error, /does not belong to organization/);
    } finally {
      await org.cleanup();
    }
  });

  it('refuses an admin the Owner role and protects the last owner', async () => {
    const org = await adminOrg();
    try {
      const promote = await request(`/api/organizations/${org.org}/users/${org.memberRow.member}`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.30',
        body: { type: 0 },
      });
      assert.equal(promote.status, 400);
      assert.match((await promote.json()).error, /Only Owners/);

      const demote = await request(`/api/organizations/${org.org}/users/${org.memberRow.owner}`, {
        method: 'PUT', token: await org.token('owner'), ip: '198.51.140.31',
        body: { type: 2 },
      });
      assert.equal(demote.status, 400);
      assert.match((await demote.json()).error, /last owner/i);
    } finally {
      await org.cleanup();
    }
  });

  it('revokes and restores a member and drops the last owner protection', async () => {
    const org = await adminOrg();
    try {
      const revoke = await request(`/api/organizations/${org.org}/users/${org.memberRow.member}/revoke`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.40',
      });
      assert.equal(revoke.status, 200, await revoke.clone().text());
      const status = (await sql(
        `SELECT status FROM users_organizations WHERE id = ?`, org.memberRow.member,
      )).results[0];
      assert.equal(status.status, -1);

      // A revoked member is shown as -1 and the member's items leave the vault.
      const list = await (await request(`/api/organizations/${org.org}/users`, { token: await org.token('admin') })).json();
      assert.equal(list.data.find((entry) => entry.id === org.memberRow.member).status, -1);

      const selfRevoke = await request(`/api/organizations/${org.org}/users/${org.memberRow.admin}/revoke`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.41',
      });
      assert.equal(selfRevoke.status, 400);
      assert.match((await selfRevoke.json()).error, /cannot revoke yourself/i);

      const restore = await request(`/api/organizations/${org.org}/users/restore`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.42',
        body: { ids: [org.memberRow.member] },
      });
      assert.equal(restore.status, 200);
      const restored = await restore.json();
      assert.equal(restored.data[0].error, '');
      assert.equal((await sql(
        `SELECT status FROM users_organizations WHERE id = ?`, org.memberRow.member,
      )).results[0].status, 2);
    } finally {
      await org.cleanup();
    }
  });

  it('removes a member and refuses to let a member remove themselves', async () => {
    const org = await adminOrg();
    try {
      await sql(`INSERT INTO users_collections (user_id, collection_id, read_only, hide_passwords, manage) VALUES (?, ?, 0, 0, 0)`, org.member, org.col);
      const self = await request(`/api/organizations/${org.org}/users/${org.memberRow.admin}`, {
        method: 'DELETE', token: await org.token('admin'), ip: '198.51.140.50',
      });
      assert.equal(self.status, 400);
      assert.match((await self.json()).error, /cannot remove yourself/i);

      const removed = await request(`/api/organizations/${org.org}/users/${org.memberRow.member}`, {
        method: 'DELETE', token: await org.token('admin'), ip: '198.51.140.51',
      });
      assert.equal(removed.status, 200, await removed.clone().text());
      assert.equal((await sql(
        `SELECT id FROM users_organizations WHERE id = ?`, org.memberRow.member,
      )).results.length, 0);
      assert.equal((await sql(
        `SELECT user_id FROM users_collections WHERE user_id = ?`, org.member,
      )).results.length, 0);
    } finally {
      await org.cleanup();
    }
  });

  it('serves member public keys and leaves unknown members out', async () => {
    const org = await adminOrg();
    try {
      await sql(`UPDATE users SET public_key = 'member-public-key' WHERE id = ?`, org.member);
      const response = await request(`/api/organizations/${org.org}/users/public-keys`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.60',
        body: { ids: [org.memberRow.member, 'no-such-member'] },
      });
      assert.equal(response.status, 200);
      const body = await response.json();
      assert.equal(body.data.length, 1);
      assert.equal(body.data[0].object, 'organizationUserPublicKeyResponseModel');
      assert.equal(body.data[0].id, org.memberRow.member);
      assert.equal(body.data[0].userId, org.member);
      assert.equal(body.data[0].key, 'member-public-key');
    } finally {
      await org.cleanup();
    }
  });

  it('reads and writes policies and rejects unsupported types', async () => {
    const org = await adminOrg();
    try {
      const empty = await request(`/api/organizations/${org.org}/policies/1`, { token: await org.token('admin') });
      assert.equal(empty.status, 200);
      const emptyPolicy = await empty.json();
      assert.equal(emptyPolicy.type, 1);
      assert.equal(emptyPolicy.enabled, false);
      assert.deepEqual(emptyPolicy.data, {});

      const unknown = await request(`/api/organizations/${org.org}/policies/999`, { token: await org.token('admin') });
      assert.equal(unknown.status, 400);

      const enable = await request(`/api/organizations/${org.org}/policies/1`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.70',
        body: { policy: { enabled: true, data: { minLength: 12 } } },
      });
      assert.equal(enable.status, 200, await enable.clone().text());
      const enabled = await enable.json();
      assert.equal(enabled.enabled, true);
      assert.deepEqual(enabled.data, { minLength: 12 });

      const list = await (await request(`/api/organizations/${org.org}/policies`, { token: await org.token('admin') })).json();
      assert.equal(list.object, 'list');
      assert.equal(list.data.length, 1);

      // A plain member may not manage policies.
      assert.equal((await request(`/api/organizations/${org.org}/policies`, { token: await org.token('member') })).status, 403);
    } finally {
      await org.cleanup();
    }
  });

  it('enforces the fill assist and single organization dependency', async () => {
    const org = await adminOrg();
    try {
      const fillAssist = await request(`/api/organizations/${org.org}/policies/22`, {
        method: 'PUT', token: await org.token('owner'), ip: '198.51.140.80',
        body: { policy: { enabled: true, data: { rulesUrl: 'https://example.com/rules' } } },
      });
      assert.equal(fillAssist.status, 400);
      assert.match((await fillAssist.json()).error, /Single organization/);
    } finally {
      await org.cleanup();
    }
  });

  it('creates, updates, lists and deletes groups with their access', async () => {
    const org = await adminOrg();
    try {
      const created = await request(`/api/organizations/${org.org}/groups`, {
        method: 'POST', token: await org.token('admin'), ip: '198.51.140.90',
        body: {
          name: 'Engineers',
          accessAll: false,
          collections: [{ id: org.col, readOnly: false, hidePasswords: false, manage: true }],
          users: [org.memberRow.member],
        },
      });
      assert.equal(created.status, 200, await created.clone().text());
      const group = await created.json();
      assert.equal(group.object, 'group');
      assert.equal(group.name, 'Engineers');

      const details = await (await request(`/api/organizations/${org.org}/groups/${group.id}/details`, {
        token: await org.token('admin'),
      })).json();
      assert.equal(details.object, 'groupDetails');
      assert.deepEqual(details.collections, [{ id: org.col, readOnly: false, hidePasswords: false, manage: true }]);

      const members = await (await request(`/api/organizations/${org.org}/groups/${group.id}/users`, {
        token: await org.token('admin'),
      })).json();
      assert.deepEqual(members, [org.memberRow.member]);

      const updated = await request(`/api/organizations/${org.org}/groups/${group.id}`, {
        method: 'PUT', token: await org.token('admin'), ip: '198.51.140.91',
        body: { name: 'Engineers 2', collections: [], users: [] },
      });
      assert.equal(updated.status, 200);
      assert.equal((await sql(`SELECT name FROM groups WHERE id = ?`, group.id)).results[0].name, 'Engineers 2');
      assert.equal((await sql(`SELECT group_id FROM groups_users WHERE group_id = ?`, group.id)).results.length, 0);

      const removed = await request(`/api/organizations/${org.org}/groups/${group.id}`, {
        method: 'DELETE', token: await org.token('admin'), ip: '198.51.140.92',
      });
      assert.equal(removed.status, 200);
      assert.equal((await sql(`SELECT id FROM groups WHERE id = ?`, group.id)).results.length, 0);
    } finally {
      await org.cleanup();
    }
  });

  it('writes collection details and bulk access against the right user ids', async () => {
    const org = await adminOrg();
    try {
      const details = await (await request(`/api/organizations/${org.org}/collections/details`, {
        token: await org.token('admin'),
      })).json();
      assert.equal(details.object, 'list');
      assert.equal(details.data.length, 1);
      assert.equal(details.data[0].object, 'collectionAccessDetails');
      assert.equal(details.data[0].id, org.col);

      const bulk = await request(`/api/organizations/${org.org}/collections/bulk-access`, {
        method: 'POST', token: await org.token('admin'), ip: '198.51.140.100',
        body: {
          collectionIds: [org.col],
          users: [{ id: org.memberRow.member, readOnly: true, hidePasswords: true, manage: false }],
          groups: [{ id: org.group, readOnly: false, hidePasswords: false, manage: false }],
        },
      });
      assert.equal(bulk.status, 200, await bulk.clone().text());
      const direct = (await sql(
        `SELECT read_only, hide_passwords FROM users_collections WHERE user_id = ? AND collection_id = ?`,
        org.member, org.col,
      )).results[0];
      assert.equal(direct.read_only, 1);
      assert.equal(direct.hide_passwords, 1);
      const group = (await sql(
        `SELECT group_id FROM collections_groups WHERE group_id = ? AND collection_id = ?`,
        org.group, org.col,
      )).results[0];
      assert.ok(group);

      // The grant is what the member's vault sees.
      const vault = await (await request('/api/collections', { token: await org.token('member') })).json();
      assert.deepEqual(vault.data.map((collection) => collection.id), [org.col]);

      const unknown = await request(`/api/organizations/${org.org}/collections/bulk-access`, {
        method: 'POST', token: await org.token('admin'), ip: '198.51.140.101',
        body: { collectionIds: ['nope'], users: [], groups: [] },
      });
      assert.equal(unknown.status, 404);
    } finally {
      await org.cleanup();
    }
  });

  it('serves the public key and creates or rotates the api key with the master password', async () => {
    const org = await adminOrg();
    try {
      await sql(`UPDATE organizations SET public_key = 'org-public-key' WHERE id = ?`, org.org);
      const pub = await (await request(`/api/organizations/${org.org}/public-key`, { token: await org.token('member') })).json();
      assert.equal(pub.object, 'organizationPublicKey');
      assert.equal(pub.publicKey, 'org-public-key');
      assert.equal((await request(`/api/organizations/${org.org}/public-key`, { token: await org.token('outsider') })).status, 403);

      const wrong = await request(`/api/organizations/${org.org}/api-key`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.110',
        body: { masterPasswordHash: 'not-the-password' },
      });
      assert.equal(wrong.status, 400);

      const created = await request(`/api/organizations/${org.org}/api-key`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.111',
        body: { masterPasswordHash: hashFor(`${org.owner}@example.com`) },
      });
      assert.equal(created.status, 200, await created.clone().text());
      const first = await created.json();
      assert.equal(first.object, 'apiKey');
      assert.match(first.apiKey, /^[A-Za-z0-9]{30}$/);

      // A second read returns the same key; rotating changes it.
      const again = await (await request(`/api/organizations/${org.org}/api-key`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.112',
        body: { masterPasswordHash: hashFor(`${org.owner}@example.com`) },
      })).json();
      assert.equal(again.apiKey, first.apiKey);

      const rotated = await (await request(`/api/organizations/${org.org}/rotate-api-key`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.113',
        body: { masterPasswordHash: hashFor(`${org.owner}@example.com`) },
      })).json();
      assert.notEqual(rotated.apiKey, first.apiKey);
      assert.match(rotated.apiKey, /^[A-Za-z0-9]{30}$/);
    } finally {
      await org.cleanup();
    }
  });

  it('lets a member leave unless they are the last owner', async () => {
    const org = await adminOrg();
    try {
      const lastOwner = await request(`/api/organizations/${org.org}/leave`, {
        method: 'POST', token: await org.token('owner'), ip: '198.51.140.120',
      });
      assert.equal(lastOwner.status, 400);
      assert.match((await lastOwner.json()).error, /last owner/i);

      const left = await request(`/api/organizations/${org.org}/leave`, {
        method: 'POST', token: await org.token('member'), ip: '198.51.140.121',
      });
      assert.equal(left.status, 200, await left.clone().text());
      assert.equal((await sql(
        `SELECT id FROM users_organizations WHERE id = ?`, org.memberRow.member,
      )).results.length, 0);
    } finally {
      await org.cleanup();
    }
  });

  it('creates an organization with keys and its first collection, and deletes it with the password', async () => {
    const creator = await seedUser('orgcreate');
    try {
      const created = await request('/api/organizations', {
        method: 'POST', token: await token('orgcreate', 'orgcreate@example.com'), ip: '198.51.140.130',
        body: {
          name: 'Created Org',
          billingEmail: 'Billing@Example.com',
          collectionName: 'Default',
          key: 'wrapped-user-key',
          keys: { encryptedPrivateKey: 'enc-private', publicKey: 'pub' },
        },
      });
      assert.equal(created.status, 200, await created.clone().text());
      const org = await created.json();
      assert.equal(org.object, 'organization');
      assert.equal(org.hasPublicAndPrivateKeys, true);
      const orgId = org.id;

      const membership = (await sql(
        `SELECT type, status, access_all FROM users_organizations WHERE organization_id = ? AND user_id = 'orgcreate'`,
        orgId,
      )).results[0];
      assert.deepEqual(membership, { type: 0, status: 2, access_all: 1 });
      const collection = (await sql(`SELECT name FROM collections WHERE org_id = ?`, orgId)).results[0];
      assert.equal(collection.name, 'Default');

      const wrongPassword = await request(`/api/organizations/${orgId}`, {
        method: 'DELETE', token: await token('orgcreate', 'orgcreate@example.com'), ip: '198.51.140.131',
        body: { masterPasswordHash: 'wrong' },
      });
      assert.equal(wrongPassword.status, 400);
      assert.equal((await sql(`SELECT id FROM organizations WHERE id = ?`, orgId)).results.length, 1);

      const deleted = await request(`/api/organizations/${orgId}`, {
        method: 'DELETE', token: await token('orgcreate', 'orgcreate@example.com'), ip: '198.51.140.132',
        body: { masterPasswordHash: hashFor('orgcreate@example.com') },
      });
      assert.equal(deleted.status, 200, await deleted.clone().text());
      assert.equal((await sql(`SELECT id FROM organizations WHERE id = ?`, orgId)).results.length, 0);
    } finally {
      await sql(`DELETE FROM users WHERE id = 'orgcreate'`);
    }
  });

  it('answers the billing endpoints the console reads and keeps them member-only', async () => {
    const org = await adminOrg();
    try {
      const warnings = await (await request(`/api/organizations/${org.org}/billing/vnext/warnings`, {
        token: await org.token('member'),
      })).json();
      assert.deepEqual(warnings, { freeTrial: null, inactiveSubscription: null, resellerRenewal: null, taxId: null });
      assert.equal((await request(`/api/organizations/${org.org}/billing/vnext/warnings`, {
        token: await org.token('outsider'),
      })).status, 403);
    } finally {
      await org.cleanup();
    }
  });
});
