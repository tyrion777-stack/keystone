// The one manifest. manifestFor(mode) is what vite.config.ts builds:
//   production (npm run build): content scripts match https pages only.
//   development (npm run build:dev, npm run dev): also plain-http localhost and
//   127.0.0.1, for local test pages and the e2e. Never shipped.
// Any mode other than "development" gets the production manifest.
// scripts/check-manifest.mjs checks the built production dist/manifest.json.

import type { ManifestV3Export } from '@crxjs/vite-plugin';

type CrxManifest = Exclude<ManifestV3Export, Promise<unknown> | ((...args: never[]) => unknown)>;
// crxjs's type has no content-script `world`; Chrome has had it since 111.
type ContentScript = NonNullable<CrxManifest['content_scripts']>[number] & {
  world?: 'ISOLATED' | 'MAIN';
};
// crxjs's type also lacks optional_host_permissions (Chrome 102).
export type ManifestV3 = Omit<CrxManifest, 'content_scripts'> & {
  content_scripts?: ContentScript[];
  optional_host_permissions?: string[];
};

const PRODUCTION_MATCHES = ['https://*/*'];
const DEV_ONLY_MATCHES = ['http://localhost/*', 'http://127.0.0.1/*'];

export function manifestFor(mode: string): ManifestV3 {
  const matches =
    mode === 'development' ? [...PRODUCTION_MATCHES, ...DEV_ONLY_MATCHES] : [...PRODUCTION_MATCHES];
  const icons = {
    '16': 'icons/icon16.png',
    '48': 'icons/icon48.png',
    '128': 'icons/icon128.png',
  };
  return {
    manifest_version: 3,
    name: 'Keystone',
    version: '0.2.0',
    description:
      'Your cryptographic identity for the web. Sign in anywhere — no passwords, no accounts.',
    permissions: ['storage', 'windows'],
    // Adding a device: the worker calls the site's pairing endpoints and its relay. Each
    // origin is asked for when the person starts a pairing there, never granted up front.
    optional_host_permissions: [...PRODUCTION_MATCHES],
    // The development build reaches this machine without asking, for local test pages.
    ...(mode === 'development' ? { host_permissions: [...DEV_ONLY_MATCHES] } : {}),
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
    },
    background: {
      service_worker: 'src/background.ts',
      type: 'module',
    },
    // Order matters: Chrome runs document_start scripts in this order, and content.ts must be
    // listening before inject.ts posts its one-time hello (see src/inject.ts).
    content_scripts: [
      {
        matches: [...matches],
        js: ['src/content.ts'],
        run_at: 'document_start',
      },
      {
        matches: [...matches],
        js: ['src/inject.ts'],
        world: 'MAIN',
        run_at: 'document_start',
      },
    ],
    action: {
      default_popup: 'popup.html',
      default_title: 'Keystone',
      default_icon: { ...icons },
    },
    icons: { ...icons },
  };
}
