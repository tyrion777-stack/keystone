import { defineConfig } from '@playwright/test';

// Browser tests of the built extension (dist/). Run `npm run build:dev` first.
// The tests launch Playwright's Chromium themselves (new headless mode), because only a
// persistent context can load an extension.
export default defineConfig({
  testDir: 'e2e',
  testMatch: '*.pw.ts',
  workers: 1,
  timeout: 60_000,
  retries: 0,
  reporter: 'list',
});
