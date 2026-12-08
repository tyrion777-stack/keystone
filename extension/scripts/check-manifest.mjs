// Fails the production build if dist/manifest.json carries a dev-only origin
// (localhost, 127.0.0.1) or a web_accessible_resources entry with a static URL,
// which would let any page probe for the extension. Run by `npm run build`.
// Usage: node scripts/check-manifest.mjs [path/to/manifest.json]
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const DEV_ONLY = ['localhost', '127.0.0.1'];

export function manifestProblems(manifest) {
  const problems = [];
  const text = JSON.stringify(manifest);
  for (const host of DEV_ONLY) {
    if (text.includes(host)) problems.push(`contains the dev-only origin "${host}"`);
  }
  for (const war of manifest.web_accessible_resources ?? []) {
    if (war.use_dynamic_url !== true) {
      problems.push(
        `web_accessible_resources ${JSON.stringify(war.resources ?? [])} has a static URL (use_dynamic_url is not true)`,
      );
    }
  }
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const file = process.argv[2] ?? 'dist/manifest.json';
  const problems = manifestProblems(JSON.parse(readFileSync(file, 'utf8')));
  if (problems.length > 0) {
    console.error(`${file} is not fit to ship:`);
    for (const p of problems) console.error(`  - ${p}`);
    process.exit(1);
  }
  console.log(`${file}: no dev-only origins, no static-URL web_accessible_resources`);
}
