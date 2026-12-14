/**
 * The security headers every response carries, and the static Web Vault routes.
 *
 * The header policy mirrors upstream's `AppHeaders` fairing (src/util.rs:28-140):
 * the same Permissions-Policy, referrer and indexing rules, a CSP everywhere
 * except on the `*-connector.html` pages (the WebAuthn/Duo clients open those in
 * popups and frames, where a CSP breaks them), and a stricter CSP on images so
 * an SVG cannot run script.
 *
 * The Web Vault is served from Workers Static Assets. The Worker handles the
 * files the Rust server generates at runtime (`/`, `/css/vaultwarden.css`,
 * `/app-id.json`) and forwards everything else to `ASSETS`, adding the cache
 * and security headers on the way out. `run_worker_first = true` in
 * wrangler.toml is what makes static requests reach this code at all.
 */
import { Hono, type Context } from 'hono';
import type { Env } from '../env';
import webVaultCss from '../static/web-vault.css';

/** SHA-256 of the stylesheet, used as its ETag. */
const cssDigest = await digest(webVaultCss);

/** The CSP for pages (src/util.rs:96-130), with this server's no-config defaults. */
const PAGE_CSP = [
  "default-src 'none'",
  "font-src 'self'",
  "manifest-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "media-src 'self'",
  "object-src 'self' blob:",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "child-src 'self' https://*.duosecurity.com https://*.duofederal.com",
  "frame-src 'self' https://*.duosecurity.com https://*.duofederal.com",
  "frame-ancestors 'self' "
    + 'chrome-extension://nngceckbapebfimnlniiiahkandclblb '
    + 'chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh '
    + 'moz-extension://*',
  "img-src 'self' data: https://haveibeenpwned.com",
  "connect-src 'self' https://api.pwnedpasswords.com https://api.2fa.directory "
    + 'https://app.simplelogin.io/api/ https://app.addy.io/api/ '
    + 'https://api.fastmail.com/ https://api.forwardemail.net',
].join('; ');

/** The CSP for images and SVG (src/util.rs:88-92). */
const IMAGE_CSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'none'; frame-src 'none'; object-src 'none'";

/** Permissions-Policy: turn off the APIs a vault does not need (src/util.rs:57). */
const PERMISSIONS_POLICY = 'accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), '
  + 'display-capture=(), document-domain=(), encrypted-media=(), execution-while-not-rendered=(), '
  + 'execution-while-out-of-viewport=(), fullscreen=(), geolocation=(), gyroscope=(), keyboard-map=(), '
  + 'magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), screen-wake-lock=(), '
  + 'sync-xhr=(), usb=(), web-share=(), xr-spatial-tracking=()';

/** Whether a path is a connector popup page, which must not get a CSP. */
export function isConnectorPage(path: string): boolean {
  return path.endsWith('connector.html');
}

/**
 * Add the headers upstream's fairing sets on every response. Cache-Control and
 * Cross-Origin-Resource-Policy are only set when the handler has not chosen
 * one, so static routes keep their long cache and images stay fetchable by the
 * desktop client's icon downloads.
 */
export function applyAppHeaders(headers: Headers, path: string): void {
  headers.set('Permissions-Policy', PERMISSIONS_POLICY);
  headers.set('Referrer-Policy', 'same-origin');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Robots-Tag', 'noindex, nofollow');
  headers.set('X-XSS-Protection', '0');

  const isImage = (headers.get('Content-Type') ?? '').startsWith('image/');
  if (!isImage) headers.set('Cross-Origin-Resource-Policy', 'same-origin');

  if (isConnectorPage(path)) {
    // These pages run inside the clients; a CSP or frame rule breaks the popup
    // they are opened in (src/util.rs:73-76).
    headers.delete('X-Frame-Options');
  } else {
    headers.set('Content-Security-Policy', isImage ? IMAGE_CSP : PAGE_CSP);
    headers.set('X-Frame-Options', 'SAMEORIGIN');
  }

  if (!headers.has('Cache-Control')) {
    headers.set('Cache-Control', 'no-cache, no-store, max-age=0');
  }
}

/** The origin of the configured domain, without a trailing slash. */
export function domainOrigin(domain: string): string {
  try {
    return new URL(domain).origin;
  } catch {
    return domain.replace(/\/$/, '');
  }
}

/** `/` is the only HTML page served with a short cache (upstream `Cached::short`). */
const SHORT_CACHE = 'public, max-age=600';
/** Every other static file keeps upstream's `Cached::long` policy. */
const LONG_CACHE = 'public, immutable, max-age=604800';

/** A request for a file under the assets directory, with the caller's headers. */
async function fetchAsset(c: Context<{ Bindings: Env }>, pathname: string): Promise<Response> {
  const url = new URL(c.req.url);
  url.pathname = pathname;
  return c.env.ASSETS!.fetch(new Request(url.toString(), { headers: c.req.raw.headers }));
}

/** A copy of `response` with one header replaced. */
function withHeader(response: Response, name: string, value: string): Response {
  const headers = new Headers(response.headers);
  headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

const webVault = new Hono<{ Bindings: Env }>();

/** `GET /` — the Web Vault's index page. */
webVault.get('/', async (c) => {
  if (!c.env.ASSETS) return c.json({ error: 'Web Vault is not installed' }, 404);
  return withHeader(await fetchAsset(c, '/index.html'), 'Cache-Control', SHORT_CACHE);
});

/** `/index.html` redirects to `/`, so the app always runs at the root URL. */
webVault.get('/index.html', (c) => c.redirect('/', 302));

/** The stylesheet the Web Vault links to, compiled from upstream's SCSS. */
webVault.get('/css/vaultwarden.css', (c) => {
  const etag = `"${cssDigest}"`;
  const headers = new Headers({
    'Content-Type': 'text/css',
    'ETag': etag,
    'Cache-Control': 'public, no-cache',
  });
  // The browser sends back the tag it has; compare as upstream does, ignoring
  // a weak `W/` prefix and list separators.
  const inm = c.req.header('If-None-Match');
  if (inm && inm.split(',').some((tag) => tag.trim().replace(/^W\//, '') === etag)) {
    return new Response(null, { status: 304, headers });
  }
  return new Response(webVaultCss, { headers });
});

/** WebAuthn trusted-facet ids, built from this server's origin. */
webVault.get('/app-id.json', (c) => {
  return c.json({
    trustedFacets: [{
      version: { major: 1, minor: 0 },
      ids: [
        domainOrigin(c.env.DOMAIN),
        'ios:bundle-id:com.8bit.bitwarden',
        'android:apk-key-hash:dUGFzUzf3lmHSLBDBIv+WaFyZMI',
      ],
    }],
  }, 200, {
    'Content-Type': 'application/fido.trusted-apps+json',
    'Cache-Control': LONG_CACHE,
  });
});

/** The path prefixes whose miss answers with the API's JSON error, never HTML. */
const API_PREFIXES = ['/api', '/identity', '/admin', '/notifications', '/alive'];

function isApiPath(path: string): boolean {
  return API_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
}

/**
 * Everything else: files from the assets binding, long cached like upstream's
 * `Cached::long`. A miss serves the Web Vault's own 404 page, except under the
 * API prefixes, where the answer stays JSON so a client never gets HTML where
 * it expects an error object.
 */
webVault.get('*', async (c) => {
  if (!c.env.ASSETS) return c.json({ error: 'Not found' }, 404);
  const response = await fetchAsset(c, c.req.path);
  if (response.status !== 404) {
    return withHeader(response, 'Cache-Control', LONG_CACHE);
  }
  if (isApiPath(c.req.path)) {
    // An unknown path under an API prefix: those routers are registered
    // before this one, so nothing else will answer it.
    return c.json({ error: 'Not found' }, 404);
  }
  // The assets router turns a direct `/404.html` request into a redirect to
  // `/` (the app's own index), which is what `not_found_handling: "404-page"`
  // applies internally. Serve the page's bytes under a 404 here instead, so a
  // missing URL never lands on the app shell.
  const page = await fetchAsset(c, '/404.html');
  if (page.status !== 200) return c.json({ error: 'Not found' }, 404);
  const headers = new Headers(page.headers);
  headers.set('Cache-Control', 'no-store');
  return new Response(page.body, { status: 404, headers });
});

export default webVault;

async function digest(text: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}
