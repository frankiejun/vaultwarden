/**
 * Rewrite the template the Rust server keeps in
 * `src/static/templates/scss/vaultwarden.scss.hbs` with the options this
 * deployment supports, then compile it into the stylesheet the Web Vault asks
 * for at `/css/vaultwarden.css`.
 *
 * The output is committed (`src/static/web-vault.css`) because the Worker must
 * not compile SCSS at request time. Re-run `npm run build:web-css` whenever the
 * templates here change. The templates are a copy of upstream's at commit
 * c03195e181bdc4db68189d4744e5baae80aa6fff (2026-11-30); diff them against
 * `src/static/templates/scss/` when syncing a new upstream release.
 *
 * The template only uses the subset of Handlebars this file implements:
 * `{{#if}}`, `{{#unless}}`, `{{else}}`, `{{> file }}` and the helpers
 * `and`, `or`, `not` and `webver` (a string comparison against the Web Vault
 * version pinned in WEB_VAULT_VERSION).
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as sass from 'sass';

const root = fileURLToPath(new URL('..', import.meta.url));
const templates = join(root, 'scripts/templates');
const output = join(root, 'src/static/web-vault.css');

/** The Web Vault release the stylesheet is written for (scripts/sync-web-vault.sh). */
export const WEB_VAULT_VERSION = 'v2026.11.2';

/**
 * The fixed options, matching what this server can do:
 *
 * - No SSO, YubiKey, passkey login, WebAuthn 2FA or emergency access.
 * - Email 2FA is kept even though mail is optional: the menu is static here,
 *   and without mail the request fails with a server error (documented).
 * - `signup_disabled` is left off. The Web Vault reads
 *   `/api/config.settings.disableUserRegistration` itself (see the upstream
 *   comment in the template), so the login link follows SIGNUPS_ALLOWED.
 * - Custom roles are not supported, so the "unsupported Custom Role options"
 *   branch is the one that hides access/manage checkboxes.
 */
const OPTIONS = {
  custom_roles_enabled: false,
  email_change_allowed: true,
  emergency_access_allowed: false,
  load_user_scss: true,
  mail_2fa_enabled: true,
  mail_enabled: true,
  password_hints_allowed: true,
  passkey_login_available: false,
  remember_2fa_disabled: false,
  sends_allowed: true,
  signup_disabled: false,
  sso_enabled: false,
  sso_only: false,
  webauthn_2fa_supported: false,
  yubico_enabled: false,
};

const HELPERS = {
  and: (...args) => args.every(Boolean),
  or: (...args) => args.some(Boolean),
  not: (value) => !value,
  /** `(webver "<2025.12.2")`: whether the pinned Web Vault is older than `version`. */
  webver: (usage) => compareVersions(WEB_VAULT_VERSION, usage),
};

/** Compare two `vYYYY.MM.P` version strings; `usage` may start with an operator. */
export function compareVersions(version, usage) {
  // The template writes the expression as a quoted string (`"<2025.12.2"`).
  const expression = String(usage).trim().replace(/^"(.*)"$/, '$1');
  const match = /^(<=|>=|<|>|=)?\s*v?([0-9.]+)\s*$/.exec(expression);
  if (!match) throw new Error(`Unsupported webver expression: ${usage}`);
  const [, operator = '=', wanted] = match;
  const normalize = (value) => String(value).replace(/^v/, '').split('.').map((part) => Number(part) || 0);
  const a = normalize(version);
  const b = normalize(wanted);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const left = a[i] ?? 0;
    const right = b[i] ?? 0;
    if (left !== right) {
      return operator === '<' || operator === '<=' ? left < right : operator === '>' || operator === '>=' ? left > right : false;
    }
  }
  return operator === '<=' || operator === '>=' || operator === '=';
}

/**
 * Render the Handlebars subset the template uses. It is small on purpose: a
 * full engine would pull a dependency into the build for four constructs.
 */
export function render(template, context, partials) {
  const tokens = template.split(/(\{\{[^}]*\}\})/);
  const renderRange = (from, to, ctx) => {
    let text = '';
    let index = from;
    while (index < to) {
      const token = tokens[index];
      const tag = token.startsWith('{{') ? token.slice(2, -2).trim() : null;
      if (tag === null) {
        text += token;
        index += 1;
      } else if (tag.startsWith('#if ') || tag.startsWith('#unless ')) {
        const unless = tag.startsWith('#unless');
        const name = tag.slice(unless ? 8 : 4).trim();
        const bodyStart = index + 1;
        const { elseAt, blockEnd } = findBlock(tokens, index);
        const value = evaluate(name, ctx);
        const enabled = unless ? !value : Boolean(value);
        if (enabled) {
          text += renderRange(bodyStart, elseAt ?? blockEnd, ctx);
        } else if (elseAt !== undefined) {
          text += renderRange(elseAt + 1, blockEnd, ctx);
        }
        index = blockEnd + 1;
      } else if (tag.startsWith('> ')) {
        const name = tag.slice(2).trim();
        const partial = partials[name];
        if (partial === undefined) throw new Error(`Unknown partial: ${name}`);
        text += render(partial, ctx, partials);
        index += 1;
      } else if (tag === 'else' || tag === '/if' || tag === '/unless') {
        throw new Error(`Unexpected {{${tag}}} outside a block`);
      } else {
        // Plain value substitution ({{name}}), which the template does not
        // currently use but keeps the renderer honest if it starts to.
        text += String(evaluate(tag, ctx) ?? '');
        index += 1;
      }
    }
    return text;
  };
  return renderRange(0, tokens.length, context);
}

/** The end of a block started at `start`, and where its `{{else}}` sits. */
function findBlock(tokens, start) {
  let depth = 0;
  let elseAt;
  for (let index = start; index < tokens.length; index += 1) {
    if (!tokens[index].startsWith('{{')) continue;
    const tag = tokens[index].slice(2, -2).trim();
    if (tag.startsWith('#if ') || tag.startsWith('#unless ')) depth += 1;
    else if (tag === '/if' || tag === '/unless') {
      depth -= 1;
      if (depth === 0) return { elseAt, blockEnd: index };
    } else if (tag === 'else' && depth === 1) elseAt = index;
  }
  throw new Error('Unterminated {{#if}} block');
}

/** Evaluate a condition: a name, a helper call, or a parenthesized expression. */
function evaluate(expression, context) {
  const trimmed = expression.trim();
  if (trimmed.startsWith('(') && trimmed.endsWith(')')) return evaluate(trimmed.slice(1, -1), context);
  const call = /^([a-z]+)\s+(.+)$/.exec(trimmed);
  if (call && HELPERS[call[1]]) {
    return HELPERS[call[1]](...splitArguments(call[2]).map((argument) => evaluate(argument, context)));
  }
  if (/^"[^"]*"$/.test(trimmed)) return trimmed.slice(1, -1);
  return context[trimmed];
}

/** Split helper arguments, keeping quoted strings and parenthesized groups whole. */
function splitArguments(source) {
  const args = [];
  let depth = 0;
  let quoted = false;
  let current = '';
  for (const character of source) {
    if (character === '"') quoted = !quoted;
    if (!quoted && character === '(') depth += 1;
    if (!quoted && character === ')') depth -= 1;
    if (!quoted && depth === 0 && /\s/.test(character)) {
      if (current) args.push(current);
      current = '';
    } else {
      current += character;
    }
  }
  if (current) args.push(current);
  return args;
}

/** The compiled stylesheet, as the Worker serves it. */
export function buildWebVaultCss() {
  const options = { ...OPTIONS };
  const partials = {
    'scss/user.vaultwarden.scss': readFileSync(join(templates, 'user.vaultwarden.scss.hbs'), 'utf8'),
  };

  // Same structure as upstream's renderer: no output while compiling, only
  // report failures already known before running the compiler.
  let scss = render(readFileSync(join(templates, 'vaultwarden.scss.hbs'), 'utf8'), options, partials);
  try {
    return compile(scss);
  } catch {
    scss = render(readFileSync(join(templates, 'vaultwarden.scss.hbs'), 'utf8'), { ...options, load_user_scss: false }, partials);
    return compile(scss);
  }
}

function compile(scss) {
  return sass.compileString(scss, { style: 'compressed' }).css.trim();
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const css = buildWebVaultCss();
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, css);
  console.log(`Wrote ${output} (${Buffer.byteLength(css)} bytes)`);
}
