/**
 * The admin panel pages.
 *
 * Upstream renders a set of Handlebars templates over Bootstrap
 * (src/static/templates/admin). Here the same pages are produced as plain
 * strings, and the small script at the end of each page calls the admin API
 * under `/admin/api`. The markup is deliberately plain: no CDN assets, because
 * a self-hosted server should not need one, and no template engine, because
 * there are only four pages.
 *
 * Every page is behind the VW_ADMIN cookie, which the caller checks. The login
 * page is the one exception: it is what the unauthenticated are shown.
 */
import { Env } from '../env';
import { getDb } from '../db';
import { users, organizations, ciphers } from '../db/schema';
import { count } from 'drizzle-orm';
import { isMailEnabled } from '../mail';

/** The navigation every signed-in page shares. */
const NAV = [
  ['/admin', 'Settings'],
  ['/admin/users', 'Users'],
  ['/admin/organizations', 'Organizations'],
  ['/admin/diagnostics', 'Diagnostics'],
] as const;

const STYLE = `
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; color: #222; }
nav { background: #2b2d33; }
nav .inner { max-width: 1400px; margin: 0 auto; display: flex; align-items: center; gap: 4px; padding: 0 16px; }
nav a { color: #d5d8de; text-decoration: none; padding: 14px 12px; display: inline-block; font-size: 14px; }
nav a:hover { color: #fff; background: rgba(255,255,255,0.06); }
nav a.active { color: #fff; border-bottom: 2px solid #175DDC; }
nav .brand { font-weight: 600; color: #fff; margin-right: 12px; }
nav .spacer { flex: 1; }
nav .logout { color: #aaa; }
main { max-width: 1400px; margin: 0 auto; padding: 20px 16px 60px; }
.card { background: #fff; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); padding: 18px 20px; margin-bottom: 18px; }
h2 { font-size: 18px; margin: 0 0 4px; }
h3 { font-size: 15px; margin: 24px 0 8px; }
p, li { font-size: 14px; line-height: 1.6; }
small { color: #666; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #eee; vertical-align: top; }
th { color: #555; font-weight: 600; white-space: nowrap; }
tr:hover td { background: #fafbfc; }
.badge { display: inline-block; padding: 1px 7px; border-radius: 10px; font-size: 11px; margin-right: 4px; white-space: nowrap; }
.ok { background: #e3f5e9; color: #1d7a3e; }
.bad { background: #fde8e6; color: #b0281a; }
.warn { background: #fff4d6; color: #8a6100; }
.muted { background: #eef0f3; color: #555; }
button { font: inherit; font-size: 12px; padding: 4px 9px; border: 1px solid #ccc; background: #fff; border-radius: 4px; cursor: pointer; margin: 0 4px 3px 0; }
button:hover { background: #f0f2f5; }
button.danger { color: #b0281a; border-color: #e4b5b0; }
button.primary { background: #175DDC; color: #fff; border-color: #175DDC; }
button.primary:hover { background: #1252b3; }
input[type=text], input[type=email], input[type=password] { font: inherit; padding: 6px 9px; border: 1px solid #ccc; border-radius: 4px; }
.toolbar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 12px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #555; }
dl { display: grid; grid-template-columns: 220px 1fr; gap: 6px 16px; font-size: 14px; }
dt { color: #555; }
dd { margin: 0; }
.login { max-width: 360px; margin: 90px auto; }
.login input { width: 100%; margin: 8px 0; }
.login button { width: 100%; padding: 9px; }
.error { background: #fde8e6; color: #b0281a; padding: 8px 10px; border-radius: 4px; margin-bottom: 10px; font-size: 13px; }
`;

/** Escape text that came from the database before putting it in the page. */
function esc(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** A full page with the shared navigation. */
function layout(active: string, title: string, content: string): string {
  const links = NAV.map(([href, label]) =>
    `<a href="${href}"${href === active ? ' class="active"' : ''}>${label}</a>`).join('');
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex,nofollow">
  <title>${esc(title)} - Vaultwarden Admin</title>
  <style>${STYLE}</style>
</head>
<body>
  <nav><div class="inner">
    <span class="brand">Vaultwarden Admin</span>
    ${links}
    <span class="spacer"></span>
    <a class="logout" href="/admin/logout">Log Out</a>
  </div></nav>
  <main>${content}</main>
</body>
</html>`;
}

/** The page someone without a valid session sees. */
export function renderLoginPage(options: { error?: string; redirect?: string } = {}): string {
  const error = options.error ? `<div class="error">${esc(options.error)}</div>` : '';
  const redirect = options.redirect ? `<input type="hidden" name="redirect" value="${esc(options.redirect)}">` : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="robots" content="noindex,nofollow">
  <title>Vaultwarden Admin</title>
  <style>${STYLE}</style>
</head>
<body>
  <form class="login card" method="POST" action="/admin/login">
    <h2>Vaultwarden Admin</h2>
    <p><small>Enter the administrator token to sign in.</small></p>
    ${error}
    ${redirect}
    <input type="password" name="token" placeholder="Admin token" required autofocus>
    <button class="primary" type="submit">Log In</button>
  </form>
</body>
</html>`;
}

/** The small helpers every page's script uses: a request, and an alert on error. */
const SCRIPT_HELPERS = `
async function api(path, options = {}) {
  const response = await fetch(path, {
    method: options.method || 'GET',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  });
  let body = null;
  try { body = await response.json(); } catch (e) { /* not JSON */ }
  if (!response.ok) {
    const message = (body && (body.errorModel?.message || body.error || body.message)) || response.statusText;
    throw new Error(message || ('HTTP ' + response.status));
  }
  return body;
}

async function act(path, body, success, reload = true) {
  try {
    await api(path, { method: 'POST', body });
    alert(success);
    if (reload) location.reload();
  } catch (e) {
    alert('Error: ' + e.message);
  }
}

function fmtDate(value) {
  if (!value) return 'Never';
  const d = new Date(value);
  return isNaN(d) ? value : d.toLocaleString();
}

function fmtSize(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let n = bytes, i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return n.toFixed(i === 0 ? 0 : 1) + ' ' + units[i];
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function badge(text, cls) {
  return '<span class="badge ' + cls + '">' + esc(text) + '</span>';
}

const ORG_TYPES = { 0: 'Owner', 1: 'Admin', 2: 'User', 3: 'Manager', 4: 'Custom' };
`;

/**
 * The settings page. This deployment's configuration lives in Worker
 * variables and secrets, so the page reports it and says it cannot be edited
 * here, the way upstream's read-only section does.
 */
export async function renderSettingsPage(env: Env): Promise<string> {
  const db = getDb(env);
  const userCount = (await db.select({ total: count() }).from(users).get())?.total ?? 0;
  const orgCount = (await db.select({ total: count() }).from(organizations).get())?.total ?? 0;
  const cipherCount = (await db.select({ total: count() }).from(ciphers).get())?.total ?? 0;
  const mail = isMailEnabled(env);

  const content = `
  <div class="card">
    <h2>Settings</h2>
    <p><small>This deployment reads its configuration from Worker variables and secrets. Change them in
    <span class="mono">wrangler.toml</span> or with <span class="mono">wrangler secret put</span>, then redeploy;
    they cannot be edited from this page.</small></p>
  </div>
  <div class="card">
    <h3 style="margin-top:0">Configuration</h3>
    <dl>
      <dt>Domain</dt><dd class="mono">${esc(env.DOMAIN)}</dd>
      <dt>Admin token</dt><dd>${env.ADMIN_TOKEN ? 'Configured' : 'Not configured'}</dd>
      <dt>Mail</dt><dd>${mail ? 'Enabled (' + esc(env.MAIL_FROM ?? 'no sender') + ')' : 'Disabled (no Resend key or sender)'}</dd>
      <dt>Require device email</dt><dd>${env.REQUIRE_DEVICE_EMAIL === 'true' ? 'Yes' : 'No'}</dd>
    </dl>
  </div>
  <div class="card">
    <h3 style="margin-top:0">Numbers</h3>
    <dl>
      <dt>Users</dt><dd>${userCount}</dd>
      <dt>Organizations</dt><dd>${orgCount}</dd>
      <dt>Items</dt><dd>${cipherCount}</dd>
    </dl>
  </div>`;

  return layout('/admin', 'Settings', content);
}

/** The users page: the table is filled from /admin/api/users. */
export function renderUsersPage(): string {
  const content = `
  <div class="card">
    <h2>Registered Users</h2>
    <div class="toolbar" style="margin-top:12px">
      <input type="text" id="search" placeholder="Search by email" style="width:240px">
      <button id="reload">Reload</button>
      <span class="spacer" style="flex:1"></span>
      <button class="danger" id="updateRevision" title="Make every client fetch new data on its next sync.">Force clients to resync</button>
    </div>
    <div style="overflow-x:auto">
      <table id="users">
        <thead><tr>
          <th>User</th><th>Created</th><th>Last active</th><th>Items</th>
          <th>Attachments</th><th>Organizations</th><th style="text-align:right">Actions</th>
        </tr></thead>
        <tbody><tr><td colspan="7"><small>Loading…</small></td></tr></tbody>
      </table>
    </div>
    <p id="pager" style="margin-top:10px"></p>
  </div>
  <div class="card">
    <h3 style="margin-top:0">Invite User</h3>
    <p><small>Creating the account by email. With mail configured the address gets an invitation;
    without it the account stays passwordless until it registers through an allowed path.</small></p>
    <form id="invite" class="toolbar" style="margin-bottom:0">
      <input type="email" id="inviteEmail" placeholder="Email address" required spellcheck="false" style="width:260px">
      <button class="primary" type="submit">Invite</button>
    </form>
  </div>
  <script>${SCRIPT_HELPERS}
  let page = 1;
  const body = document.querySelector('#users tbody');
  const pager = document.getElementById('pager');
  const search = document.getElementById('search');
  search.addEventListener('input', () => { page = 1; load(); });
  document.getElementById('reload').addEventListener('click', () => load());
  document.getElementById('updateRevision').addEventListener('click', () => {
    if (confirm('Make every client fetch new data on its next sync?')) {
      act('/admin/api/users/update_revision', undefined, 'Clients will resync next time they connect.');
    }
  });
  document.getElementById('invite').addEventListener('submit', async (event) => {
    event.preventDefault();
    const field = document.getElementById('inviteEmail');
    const email = field.value.trim();
    if (!email) return;
    try {
      await api('/admin/api/invite', { method: 'POST', body: { email } });
      field.value = '';
      alert('User invited.');
      load();
    } catch (e) { alert('Error inviting user: ' + e.message); }
  });

  function actions(u) {
    const id = esc(u.id), email = esc(u.email);
    return [
      u.twoFactorEnabled ? '<button data-act="remove-2fa" data-id="' + id + '" data-email="' + email + '">Remove 2FA</button>' : '',
      '<button data-act="deauth" data-id="' + id + '" data-email="' + email + '">Deauthorize</button>',
      '<button data-act="disable" data-id="' + id + '" data-email="' + email + '">Disable</button>',
      u.enabled ? '' : '<button data-act="enable" data-id="' + id + '" data-email="' + email + '">Enable</button>',
      '<button class="danger" data-act="delete" data-id="' + id + '" data-email="' + email + '">Delete</button>',
    ].join('');
  }

  function statusBadges(u) {
    const out = [];
    if (!u.enabled) out.push(badge('Disabled', 'bad'));
    if (u.status === 0) out.push(badge('Invited', 'warn'));
    if (u.twoFactorEnabled) out.push(badge('2FA', 'ok'));
    if (u.emailVerified) out.push(badge('Verified', 'ok'));
    if (u.premium) out.push(badge('Premium', 'muted'));
    return out.join('');
  }

  function orgCell(u) {
    if (!u.organizations || u.organizations.length === 0) return '<small>—</small>';
    return u.organizations.map((o) =>
      '<button data-act="org-type" data-user="' + esc(u.id) + '" data-email="' + esc(u.email) +
      '" data-org="' + esc(o.id) + '" data-orgname="' + esc(o.name) + '" data-type="' + o.type + '">' +
      esc(o.name) + ' · ' + esc(ORG_TYPES[o.type] ?? 'Unknown') + '</button>').join('');
  }

  function row(u) {
    return '<tr>' +
      '<td><strong>' + esc(u.name || u.email) + '</strong><br><small>' + esc(u.email) + '</small><div>' + statusBadges(u) + '</div></td>' +
      '<td>' + esc(fmtDate(u.creationDate)) + '</td>' +
      '<td>' + esc(fmtDate(u.lastActive)) + '</td>' +
      '<td>' + u.cipherCount + '</td>' +
      '<td>' + (u.attachmentCount ? u.attachmentCount + ' (' + fmtSize(u.attachmentSize) + ')' : '0') + '</td>' +
      '<td>' + orgCell(u) + '</td>' +
      '<td style="text-align:right;white-space:nowrap">' + actions(u) + '</td>' +
    '</tr>';
  }

  async function load() {
    body.innerHTML = '<tr><td colspan="7"><small>Loading…</small></td></tr>';
    try {
      const query = new URLSearchParams({ page: String(page), size: '25' });
      if (search.value.trim()) query.set('search', search.value.trim());
      const data = await api('/admin/api/users?' + query.toString());
      body.innerHTML = data.data.length ? data.data.map(row).join('') : '<tr><td colspan="7"><small>No users.</small></td></tr>';
      pager.innerHTML = 'Page ' + data.pagination.page + ' of ' + data.pagination.pages +
        ' — ' + data.pagination.count + ' users ' +
        '<button id="prev"' + (data.pagination.page <= 1 ? ' disabled' : '') + '>Previous</button>' +
        '<button id="next"' + (data.pagination.page >= data.pagination.pages ? ' disabled' : '') + '>Next</button>';
      document.getElementById('prev')?.addEventListener('click', () => { page--; load(); });
      document.getElementById('next')?.addEventListener('click', () => { page++; load(); });
    } catch (e) {
      body.innerHTML = '<tr><td colspan="7"><small>Error: ' + esc(e.message) + '</small></td></tr>';
    }
  }

  body.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-act]');
    if (!button) return;
    const { act: action, id, email, user, org, orgname, type } = button.dataset;
    const who = email || user;
    if (action === 'remove-2fa') {
      if (confirm('Remove every second factor from "' + who + '"?')) {
        act('/admin/api/users/' + id + '/remove-2fa', undefined, '2FA removed.');
      }
    } else if (action === 'deauth') {
      if (confirm('Sign "' + who + '" out of every device?')) {
        act('/admin/api/users/' + id + '/deauth', undefined, 'User signed out everywhere.');
      }
    } else if (action === 'disable') {
      if (confirm('Disable "' + who + '"? Their open sessions will end.')) {
        act('/admin/api/users/' + id, { enabled: false }, 'User disabled.');
      }
    } else if (action === 'enable') {
      act('/admin/api/users/' + id, { enabled: true }, 'User enabled.');
    } else if (action === 'delete') {
      const typed = prompt('To delete "' + who + '", type the email address below.', '');
      if (typed !== null) {
        if (typed.trim().toLowerCase() === String(email).toLowerCase()) {
          fetch('/admin/api/users/' + id, { method: 'DELETE', credentials: 'same-origin' })
            .then((r) => r.ok ? r.json() : r.json().then((b) => { throw new Error(b.error || r.statusText); }))
            .then(() => { alert('User deleted.'); load(); })
            .catch((e) => alert('Error deleting user: ' + e.message));
        } else {
          alert('Wrong email, please try again.');
        }
      }
    } else if (action === 'org-type') {
      const options = Object.entries(ORG_TYPES).map(([value, label]) => value + ' = ' + label).join(', ');
      const picked = prompt('New role for ' + who + ' in ' + orgname + ' (' + options + '):', type);
      if (picked !== null) {
        const value = Number(picked);
        if (!Number.isInteger(value) || !(value in ORG_TYPES)) { alert('Invalid role.'); return; }
        act('/admin/api/users/org_type', { user_uuid: user, org_uuid: org, user_type: value }, 'Role updated.');
      }
    }
  });

  load();
  </script>`;
  return layout('/admin/users', 'Users', content);
}

/** The organizations page: the table is filled from /admin/api/organizations. */
export function renderOrganizationsPage(): string {
  const content = `
  <div class="card">
    <h2>Organizations</h2>
    <div class="toolbar" style="margin-top:12px"><button id="reload">Reload</button></div>
    <div style="overflow-x:auto">
      <table id="orgs">
        <thead><tr>
          <th>Organization</th><th>Users</th><th>Items</th><th>Attachments</th><th>Misc</th>
          <th style="text-align:right">Actions</th>
        </tr></thead>
        <tbody><tr><td colspan="6"><small>Loading…</small></td></tr></tbody>
      </table>
    </div>
  </div>
  <script>${SCRIPT_HELPERS}
  const body = document.querySelector('#orgs tbody');
  document.getElementById('reload').addEventListener('click', () => load());

  function row(o) {
    return '<tr>' +
      '<td><strong>' + esc(o.name) + '</strong><div><small>' + esc(o.billingEmail || '') + '</small></div>' +
        '<span class="mono">' + esc(o.id) + '</span></td>' +
      '<td>' + (o.seats ? o.userCount + ' / ' + o.seats : o.userCount) + '</td>' +
      '<td>' + o.cipherCount + '</td>' +
      '<td>' + (o.attachmentCount ? o.attachmentCount + ' (' + fmtSize(o.attachmentSize) + ')' : '0') + '</td>' +
      '<td><small>Collections: ' + o.collectionCount + '<br>Groups: ' + o.groupCount + '<br>Events: ' + o.eventCount + '</small></td>' +
      '<td style="text-align:right;white-space:nowrap"><button class="danger" data-id="' + esc(o.id) +
        '" data-name="' + esc(o.name) + '">Delete Organization</button></td>' +
    '</tr>';
  }

  async function load() {
    body.innerHTML = '<tr><td colspan="6"><small>Loading…</small></td></tr>';
    try {
      const data = await api('/admin/api/organizations');
      body.innerHTML = data.data.length ? data.data.map(row).join('') : '<tr><td colspan="6"><small>No organizations.</small></td></tr>';
    } catch (e) {
      body.innerHTML = '<tr><td colspan="6"><small>Error: ' + esc(e.message) + '</small></td></tr>';
    }
  }

  body.addEventListener('click', (event) => {
    const button = event.target.closest('button[data-id]');
    if (!button) return;
    const { id, name } = button.dataset;
    if (!confirm('WARNING: All data of this organization (' + name + ') will be lost. This cannot be undone. Continue?')) return;
    const typed = prompt('To delete "' + name + '", type the organization id below.', '');
    if (typed === null) return;
    if (typed.trim() !== id) { alert('Wrong organization id, please try again.'); return; }
    act('/admin/api/organizations/' + id + '/delete', undefined, 'Organization deleted.');
  });

  load();
  </script>`;
  return layout('/admin/organizations', 'Organizations', content);
}

/** The diagnostics page, filled from /admin/api/diagnostics. */
export function renderDiagnosticsPage(): string {
  const content = `
  <div class="card">
    <h2>Diagnostics</h2>
    <div class="toolbar" style="margin-top:12px"><button id="reload">Reload</button></div>
    <div id="checks"><small>Loading…</small></div>
  </div>
  <script>${SCRIPT_HELPERS}
  async function load() {
    const container = document.getElementById('checks');
    try {
      const data = await api('/admin/api/diagnostics');
      container.innerHTML =
        '<h3 style="margin-top:0">Versions</h3><dl>' +
        '<dt>Server</dt><dd class="mono">' + esc(data.serverVersion) + '</dd>' +
        '<dt>Database</dt><dd>' + esc(data.database.type) + ' (' + esc(data.database.version) + ')</dd>' +
        '<dt>Runtime</dt><dd>' + esc(data.environment.runtime) + '</dd>' +
        '<dt>Checked</dt><dd>' + esc(fmtDate(data.lastRun)) + '</dd>' +
        '</dl>' +
        '<h3>Totals</h3><dl>' +
        '<dt>Users</dt><dd>' + data.userCount + '</dd>' +
        '<dt>Organizations</dt><dd>' + data.organizationCount + '</dd>' +
        '<dt>Items</dt><dd>' + data.cipherCount + '</dd>' +
        '</dl>';
    } catch (e) {
      container.innerHTML = '<small>Error: ' + esc(e.message) + '</small>';
    }
  }
  document.getElementById('reload').addEventListener('click', () => load());
  load();
  </script>`;
  return layout('/admin/diagnostics', 'Diagnostics', content);
}
