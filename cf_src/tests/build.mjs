import { buildSync } from 'esbuild';

buildSync({
  entryPoints: ['tests/worker.ts'],
  outfile: '.test-build/test-worker.js',
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'esnext',
  sourcemap: true,
  // The schema is imported from migrations/0000_initial.sql, so it has to be
  // bundled as text, the way wrangler bundles it in a real deployment. The
  // generated Vaultwarden stylesheet is text for the same reason.
  loader: { '.sql': 'text', '.css': 'text' },
});
