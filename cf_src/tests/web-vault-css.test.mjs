/**
 * Unit tests for the Web Vault stylesheet builder (scripts/build-web-css.mjs).
 *
 * The builder renders upstream's `vaultwarden.scss.hbs` with the small
 * Handlebars subset it implements and compiles it with sass. These tests pin
 * the two things that matter: the conditional blocks hide the features this
 * server does not have, and the compiled file the Worker bundles matches what
 * the builder produces when run again (so a template edit without a rebuild
 * fails here instead of shipping a stale stylesheet).
 */
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { buildWebVaultCss, compareVersions, render } from '../scripts/build-web-css.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));

describe('web vault stylesheet', () => {
  it('compiles the upstream template with this server options', () => {
    const css = buildWebVaultCss();
    assert.ok(css.length > 500, 'the stylesheet must not be empty');
    // YubiKey (3), passkey (7) and emergency access are hidden; Email 2FA (1)
    // stays, because the menu is static and mail is an optional deployment
    // setting.
    assert.match(css, /\.providers-2fa-3/);
    assert.match(css, /\.providers-2fa-7/);
    assert.equal(css.includes('.providers-2fa-1'), false);
    assert.match(css, /settings\/emergency-access/);
    // The hidden selectors are merged into one rule.
    assert.match(css, /display:\s*none ?!important/);
  });

  it('matches the committed stylesheet the Worker serves', async () => {
    const committed = await readFile(join(root, 'src/static/web-vault.css'), 'utf8');
    assert.equal(
      committed.trim(),
      buildWebVaultCss(),
      'src/static/web-vault.css is stale; run `npm run build:web-css`',
    );
  });

  it('is rebuilt by the npm script', () => {
    // The script must run from a plain Node without extra arguments.
    const output = execFileSync(process.execPath, [join(root, 'scripts/build-web-css.mjs')], { encoding: 'utf8' });
    assert.match(output, /Wrote .*web-vault\.css/);
  });

  it('implements the helpers the template uses', () => {
    const partials = { 'x': 'partial' };
    assert.equal(render('{{#if a}}yes{{else}}no{{/if}}', { a: true }, partials), 'yes');
    assert.equal(render('{{#if a}}yes{{else}}no{{/if}}', { a: false }, partials), 'no');
    assert.equal(render('{{#unless a}}no{{/unless}}', { a: false }, partials), 'no');
    assert.equal(render('{{#if (and a b)}}both{{/if}}', { a: true, b: true }, partials), 'both');
    assert.equal(render('{{#if (and a b)}}both{{else}}not{{/if}}', { a: true, b: false }, partials), 'not');
    assert.equal(render('{{#if (not a)}}off{{/if}}', { a: false }, partials), 'off');
    assert.equal(render('{{> x }}', {}, partials), 'partial');
  });

  it('compares versions the way the webver helper expects', () => {
    assert.equal(compareVersions('v2026.11.2', '"<2025.12.2"'), false);
    assert.equal(compareVersions('v2025.1.0', '"<2025.12.2"'), true);
    assert.equal(compareVersions('v2025.12.2', '"<2025.12.2"'), false);
    assert.equal(compareVersions('v2025.12.2', '">=2025.12.2"'), true);
  });
});
