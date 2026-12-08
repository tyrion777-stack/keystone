// The approval window ignores keystrokes and clicks until it has been shown and focused
// for a full second (src/approval-gate.ts). A site opens the window while the person may be
// typing into the site; without the gate, an Enter or Space meant for the site approves.
//
// Loads dist/ into Playwright's Chromium. Run `npm run build:dev` first: the test site is
// http://localhost, which only the development manifest matches. By default it runs in
// Chromium's new headless mode. With E2E_HEADED=1 (under xvfb in CI) it runs headed, which
// the window-switch test needs: headless has no real window focus to lose.
import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { test, expect, chromium, type BrowserContext, type Page } from '@playwright/test';
import { verifySignIn, type SignedMessage } from '../../wasm/js/keystone-core';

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
    r.end('<!doctype html><title>some site</title><input id="field">');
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

  // Make a key, as the popup does. This leaves the extension unlocked.
  popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  const setup = await popup.evaluate(
    pw => chrome.runtime.sendMessage({ type: 'SETUP_GENERATE', password: pw }),
    PASSWORD,
  ) as { ok: boolean; pubkeyHex: string };
  expect(setup.ok).toBe(true);
  pubkey = setup.pubkeyHex;

  site = await context.newPage();
  await site.goto(`${origin}/`);
  try {
    await site.waitForFunction(() => (window as any).keystone?.isInstalled, null, { timeout: 15_000 });
  } catch (e) {
    console.log('site never got window.keystone:', site.url(), await site.content().catch(() => '?'));
    throw e;
  }
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

type Outcome = { done: false } | { done: true; value?: SignedMessage; error?: string };

/** The site asks for a sign-in; returns the approval window once it shows the request. */
async function askSignIn(): Promise<{ w: Page; shownAt: number; challenge: string; outcome: () => Promise<Outcome> }> {
  const challenge = [...crypto.getRandomValues(new Uint8Array(32))]
    .map(b => b.toString(16).padStart(2, '0')).join('');
  // These tests ask more often than a site may (src/rate-limit.ts; three requests, and none
  // after a Deny, for 20 s). The limits are not what is tested here, so start each request
  // with a full budget. e2e/request-lifecycle.pw.ts tests the limits.
  await popup.evaluate(() => chrome.storage.session.remove('rate_limit'));
  const opened = context.waitForEvent('page', p => p.url().includes('approval.html'));
  await site.evaluate(c => {
    const w = window as any;
    w.__outcome = { done: false };
    w.keystone.signIn(c).then(
      (value: unknown) => { w.__outcome = { done: true, value }; },
      (e: Error) => { w.__outcome = { done: true, error: e.message }; },
    );
  }, challenge);
  // If the extension refuses the sign-in, no window opens: fail now, saying why.
  let settled = false;
  const refused = site.waitForFunction(() => (window as any).__outcome.done, null, { timeout: 0 })
    .then(() => site.evaluate(() => (window as any).__outcome), () => null)
    .then(o => { if (!settled) throw new Error(`no approval window: ${JSON.stringify(o)}`); });
  const w = await Promise.race([opened, refused as Promise<never>]);
  settled = true;
  await w.waitForSelector('#content:not([hidden])');
  const shownAt = Date.now();
  return { w, shownAt, challenge, outcome: () => site.evaluate(() => (window as any).__outcome) };
}

const sleepUntil = (t: number) => new Promise(r => setTimeout(r, Math.max(0, t - Date.now())));

test('nothing has focus, and Enter, Space or a click in the first 900 ms sign nothing', async () => {
  const { w, shownAt, challenge, outcome } = await askSignIn();

  expect(await w.evaluate(() => document.activeElement === document.body)).toBe(true);
  expect(await w.locator('#approve-btn').isDisabled()).toBe(true);

  // A person still typing into the site: Enter and Space, and a stray click on Approve.
  while (Date.now() - shownAt < 900) {
    await w.keyboard.press('Enter');
    await w.keyboard.press(' ');
    await w.locator('#approve-btn').click({ force: true, timeout: 200 }).catch(() => {});
  }
  expect(Date.now() - shownAt).toBeLessThan(1000);
  expect(await outcome()).toEqual({ done: false });
  expect(w.isClosed()).toBe(false);

  // Even once the second has passed, the keys still land on nothing.
  await sleepUntil(shownAt + 1100);
  await w.keyboard.press('Enter');
  await w.keyboard.press(' ');
  await w.waitForTimeout(200);
  expect(await outcome()).toEqual({ done: false });

  // A click after the second signs, and the sign-in verifies for this site.
  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
  const result = await outcome();
  expect(result.done && result.value).toBeTruthy();
  const signed = (result as { value: SignedMessage }).value;
  expect(await verifySignIn(signed, origin, challenge)).toBe(pubkey);
});

test('a click made by script, not the person, signs nothing even when armed', async () => {
  const { w, shownAt, outcome } = await askSignIn();
  await sleepUntil(shownAt + 1100);
  expect(await w.locator('#approve-btn').isEnabled()).toBe(true);
  await w.evaluate(() => (document.getElementById('approve-btn') as HTMLButtonElement).click());
  await w.waitForTimeout(300);
  expect(await outcome()).toEqual({ done: false });

  await w.keyboard.press('Escape');
  await w.waitForEvent('close');
  expect(await outcome()).toEqual({ done: true, error: 'User denied the request' });
});

test('switching away disarms at once, and coming back waits a full second again', async () => {
  test.skip(!HEADED, 'needs real window focus: run headed (E2E_HEADED=1, under xvfb in CI)');
  const { w, shownAt, outcome } = await askSignIn();
  // Playwright tells every page it has focus; turn that off so this window sees the real
  // blur and focus that switching windows causes.
  const cdp = await context.newCDPSession(w);
  await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: false });
  await sleepUntil(shownAt + 1100);
  await expect(w.locator('#approve-btn')).toBeEnabled();

  const approvalWindow = await w.evaluate(async () => (await chrome.windows.getCurrent()).id!);
  const other = await popup.evaluate(async () => (await chrome.windows.create({ focused: true })).id!);
  await expect(w.locator('#approve-btn')).toBeDisabled({ timeout: 2000 });

  await popup.evaluate(id => chrome.windows.update(id, { focused: true }), approvalWindow);
  const back = Date.now();
  await w.waitForFunction(() => document.hasFocus());
  while (Date.now() - back < 900) {
    await w.locator('#approve-btn').click({ force: true, timeout: 200 }).catch(() => {});
  }
  expect(await outcome()).toEqual({ done: false });

  await sleepUntil(back + 1100);
  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
  expect((await outcome() as { value?: SignedMessage }).value?.author).toBe(pubkey);
  await popup.evaluate(id => chrome.windows.remove(id), other);
});

test('locked: after a wrong password the gate closes again for a full second', async () => {
  await popup.evaluate(() => chrome.runtime.sendMessage({ type: 'LOCK' }));
  const { w, shownAt, challenge, outcome } = await askSignIn();
  expect(await w.evaluate(() => document.activeElement === document.body)).toBe(true);

  // Enter in the password field before the second is up submits nothing.
  await w.locator('#ap-pw').fill('wrong password');
  await w.locator('#ap-pw').press('Enter');
  await w.waitForTimeout(100);
  expect(await w.locator('#ap-error').textContent()).toBe('');

  await sleepUntil(shownAt + 1100);
  await w.locator('#ap-pw').press('Enter');
  await expect(w.locator('#ap-error')).toHaveText(/Wrong/);
  const refusedAt = Date.now();
  expect(await w.locator('#approve-btn').isDisabled()).toBe(true);
  expect(await w.evaluate(() => document.activeElement?.id)).not.toBe('approve-btn');

  await w.locator('#ap-pw').fill(PASSWORD);
  await w.locator('#ap-pw').press('Enter');
  await w.waitForTimeout(100);
  if (Date.now() - refusedAt < 900) expect(await outcome()).toEqual({ done: false });

  await sleepUntil(refusedAt + 1100);
  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
  const result = await outcome() as { value: SignedMessage };
  expect(await verifySignIn(result.value, origin, challenge)).toBe(pubkey);
});
