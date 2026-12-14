/**
 * A `.css` file, bundled as text.
 *
 * `/css/vaultwarden.css` is generated at build time and committed, because the
 * Worker must not run the SCSS compiler at request time. Wrangler's default
 * module rules do not cover `.css`, so wrangler.toml declares it as a Text
 * rule, and the test build uses esbuild's text loader.
 */
declare module '*.css' {
  const content: string;
  export default content;
}
