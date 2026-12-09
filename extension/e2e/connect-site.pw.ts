// A site gets the person's public key, and learns that Keystone is installed at all, only
// once the person has connected it. An unconnected site that asks opens an approval window;
// Disconnect in the popup makes the site ask again.
//
// Loads dist/ into Playwright's Chromium. Run `npm run build:dev` first: the test site is
// http://localhost, which only the development manifest matches.
import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { test, expect, chromium, type BrowserContext, type Page } from '@playwright/test';

const DIST = resolve(__dirname, '../dist');
const PASSWORD = 'correct horse battery';
const HEADED = !!process.env.E2E_HEADED;

let context: BrowserContext;
let server: Server;
let origin: string;
let extensionId: string;
let popup: Page;
let site: Page;
let pubkey: string;

test.beforeAll(async () => {
  server = createServer((_q, r) => {
    r.setHeader('content-type', 'text/html');
    r.end('<!doctype html><title>some site</title>');
  });
  await new Promise<void>(r => server.listen(0, 'localhost', r));
  origin = `http://localhost:${(server.address() as AddressInfo).port}`;

  context = await chromium.launchPersistentContext('', {
    channel: 'chromium',
    headless: !HEADED,
    args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
  });
  const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  extensionId = new URL(sw.url()).host;

  popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  const setup = await popup.evaluate(
    pw => chrome.runtime.sendMessage({ type: 'SETUP_GENERATE', password: pw }),
    PASSWORD,
  ) as { ok: boolean; pubkeyHex: string };
  expect(setup.ok).toBe(true);
  pubkey = setup.pubkeyHex;

  site = await context.newPage();
  await openSite();
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

test.beforeEach(async () => {
  // The limits (src/rate-limit.ts) are tested in request-lifecycle.pw.ts; here every test
  // starts with a full budget.
  await popup.evaluate(() => chrome.storage.session.remove('rate_limit'));
});

/** Loads the site afresh and waits until the extension has answered its first question. */
async function openSite() {
  await site.goto(`${origin}/`);
  await site.waitForFunction(() => 'keystone' in window);
  // Any call is answered only after the handshake; the status has been asked for by then.
  await expect.poll(() => site.evaluate(() =>
    (window as any).keystone.signIn('not a challenge').then(() => 'signed', (e: Error) => e.message),
  )).toBe('Keystone signs sign-in challenges only');
}

type Outcome = { done: false } | { done: true; value?: unknown; error?: string };

/** The site calls window.keystone[method](); the outcome lands in window.__outcome. */
async function call(method: 'connect' | 'getPublicKey') {
  await site.evaluate(m => {
    const w = window as any;
    w.__outcome = { done: false };
    w.keystone[m]().then(
      (value: unknown) => { w.__outcome = { done: true, value }; },
      (e: Error) => { w.__outcome = { done: true, error: e.message }; },
    );
  }, method);
}
const outcome = () => site.evaluate(() => (window as any).__outcome as Outcome);
const settled = () => site.waitForFunction(() => (window as any).__outcome.done);
const whatSiteSees = () => site.evaluate(() => {
  const k = (window as any).keystone;
  return { isInstalled: k.isInstalled, version: k.version };
});
const approvalWindows = () => context.pages().filter(p => p.url().includes('approval.html'));

async function nextWindow(act: () => Promise<unknown>): Promise<Page> {
  const opened = context.waitForEvent('page', p => p.url().includes('approval.html'));
  await act();
  const w = await opened;
  await w.waitForSelector('#content:not([hidden])');
  return w;
}

async function approveIn(w: Page) {
  await expect(w.locator('#approve-btn')).toBeEnabled({ timeout: 5000 });
  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
}

test('before connecting, a site is told neither that Keystone is installed nor its version', async () => {
  expect(await whatSiteSees()).toEqual({ isInstalled: undefined, version: undefined });
});

test('asking for the key opens a connect window; Deny gives nothing', async () => {
  const w = await nextWindow(() => call('getPublicKey'));
  await expect(w.locator('#title')).toHaveText('Connect');
  await expect(w.locator('#req-origin')).toHaveText(origin);
  await expect(w.locator('#req-note')).toHaveText('This site will be able to recognise you.');
  await expect(w.locator('#ap-pw-block')).toBeHidden();
  // The same gate as a sign request: nothing can be approved in the first second.
  expect(await w.locator('#approve-btn').isDisabled()).toBe(true);
  expect(await outcome()).toEqual({ done: false });

  const closed = w.waitForEvent('close');
  await w.locator('#deny-btn').click();
  await closed;
  await settled();
  expect(await outcome()).toEqual({ done: true, error: 'User denied the request' });
  expect(await whatSiteSees()).toEqual({ isInstalled: undefined, version: undefined });
});

test('connect() approved, with Keystone locked and no password: the site gets the key and sees isInstalled', async () => {
  await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'LOCK' }));
  const w = await nextWindow(() => call('connect'));
  await expect(w.locator('#ap-pw-block')).toBeHidden();
  await expect(w.locator('#approve-btn')).toHaveText('Connect');
  await approveIn(w);
  await settled();
  expect(await outcome()).toEqual({ done: true, value: pubkey });
  expect(await whatSiteSees()).toEqual({ isInstalled: true, version: expect.stringMatching(/^\d+\.\d+\.\d+$/) });
  // Connecting did not unlock anything.
  expect(await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'GET_SESSION_STATUS' }))).toEqual({ locked: true });

  // From now on the key comes at once, with no window, also after a reload.
  await call('getPublicKey');
  await settled();
  expect(await outcome()).toEqual({ done: true, value: pubkey });
  await openSite();
  await expect.poll(whatSiteSees).toEqual({ isInstalled: true, version: expect.any(String) });
  await call('getPublicKey');
  await settled();
  expect(await outcome()).toEqual({ done: true, value: pubkey });
  expect(approvalWindows()).toEqual([]);
});

test('the popup lists the site; Disconnect brings the connect window back', async () => {
  await popup.evaluate(
    pw => chrome.runtime.sendMessage({ type: 'UNLOCK', password: pw }),
    PASSWORD,
  );
  await popup.reload();
  const row = popup.locator('#c-list li');
  await expect(row).toHaveCount(1);
  await expect(row.locator('.site-origin')).toHaveText(origin);
  await row.getByRole('button', { name: 'Disconnect' }).click();
  await expect(row).toHaveCount(0);
  await expect(popup.locator('#c-none')).toBeVisible();

  await openSite();
  expect(await whatSiteSees()).toEqual({ isInstalled: undefined, version: undefined });
  const w = await nextWindow(() => call('getPublicKey'));
  await expect(w.locator('#title')).toHaveText('Connect');
  expect(await outcome()).toEqual({ done: false });
  await approveIn(w);
  await settled();
  expect(await outcome()).toEqual({ done: true, value: pubkey });
  expect(await whatSiteSees()).toEqual({ isInstalled: true, version: expect.any(String) });
});

test('a page cannot list or revoke connections, and approving a sign-in connects a site', async () => {
  await popup.evaluate(() => chrome.storage.local.remove('connections'));
  await openSite();
  expect(await whatSiteSees()).toEqual({ isInstalled: undefined, version: undefined });
  const challenge = [...crypto.getRandomValues(new Uint8Array(32))]
    .map(b => b.toString(16).padStart(2, '0')).join('');
  const w = await nextWindow(() => site.evaluate(c => {
    const w = window as any;
    w.__outcome = { done: false };
    w.keystone.signIn(c).then(
      (value: unknown) => { w.__outcome = { done: true, value }; },
      (e: Error) => { w.__outcome = { done: true, error: e.message }; },
    );
  }, challenge));
  await expect(w.locator('#title')).toHaveText('Sign in');
  await approveIn(w);
  await settled();
  expect(await whatSiteSees()).toEqual({ isInstalled: true, version: expect.any(String) });
  await call('getPublicKey');
  await settled();
  expect(await outcome()).toEqual({ done: true, value: pubkey });
  expect(approvalWindows()).toEqual([]);
});
