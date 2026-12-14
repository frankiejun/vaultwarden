/**
 * The global equivalent-domain list, bundled as JSON.
 *
 * `resolveJsonModule` gives the import its real type; this cast makes the
 * type match the shape of the file exactly (src/static/global_domains.json).
 */
declare module '*/global_domains.json' {
  const domains: Array<{ type: number; domains: string[]; excluded: boolean }>;
  export default domains;
}
