import { resolve } from 'path';
import { defineConfig } from 'vite';
import { crx, type CrxPlugin } from '@crxjs/vite-plugin';
import { manifestFor } from './manifest.config';

// manifest.config.ts is the one manifest: manifestFor(mode) is what ships.
// npm run build is production mode; npm run build:dev and npm run dev are development.

// crxjs lists every content script under web_accessible_resources for <all_urls> with
// use_dynamic_url false, so any page could probe for the extension at a fixed URL. Ours
// are self-contained scripts that Chrome injects from the manifest and nothing fetches
// them by URL, so the entry is dropped. scripts/check-manifest.mjs checks the result.
// crxjs moves its own manifest writer to the end of the plugin list, so this uses the
// hook crxjs provides for editing the manifest it renders (it calls every plugin's
// renderCrxManifest in order, after its own web-accessible-resources step).
function stripWebAccessibleResources(): CrxPlugin {
  return {
    name: 'keystone:strip-web-accessible-resources',
    enforce: 'post',
    renderCrxManifest(manifest) {
      delete manifest.web_accessible_resources;
      return manifest;
    },
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [crx({ manifest: manifestFor(mode) }), stripWebAccessibleResources()],
  build: {
    target: 'chrome114',
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        approval: resolve(__dirname, 'approval.html'),
      },
    },
  },
}));
