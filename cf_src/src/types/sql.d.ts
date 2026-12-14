/**
 * A `.sql` file, bundled as text.
 *
 * Wrangler bundles `.sql` files as Text modules by default, and the test
 * build uses esbuild's text loader, so the import yields the file's contents.
 */
declare module '*.sql' {
  const content: string;
  export default content;
}
