// A sign request outlives the worker that took it, and a site cannot flood the person with
// approval windows.
//
// Chrome stops an idle extension worker after about 30 s; the approval window can stay open
// for two minutes. The worker therefore keeps a waiting request in chrome.storage.session and
// pushes the result to the page when the person decides (src/background.ts). Here the worker
// is stopped by hand, through the DevTools protocol, while the window is open.
//
// Loads dist/ into Playwright's Chromium. Run `npm run build:dev` first: the test site is
// http://localhost, which only the development manifest matches.
import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { test, expect, chromium, type BrowserContext, type CDPSession, type Page } from '@playwright/test';
import { verifySignIn, type SignedMessage } from '../../wasm/js/keystone-core';

const DIST = resolve(__dirname, '../dist');
const PASSWORD = 'correct horse battery';
const HEADED = !!process.env.E2E_HEADED;
const DENIED = 'User denied the request';

let context: BrowserContext;
let server: Server;
let origin: string;
let extensionId: string;
let popup: Page;
let site: Page;
let pubkey: string;
let cdp: CDPSession;
// The extension's worker, as the browser reports it: its version id (needed to stop it) and
// whether it is running.
let worker: { versionId: string; runningStatus: string } | undefined;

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

  cdp = await context.newCDPSession(popup);
  cdp.on('ServiceWorker.workerVersionUpdated', e => {
    for (const v of e.versions) worker = { versionId: v.versionId, runningStatus: v.runningStatus };
  });
  await cdp.send('ServiceWorker.enable');

  site = await context.newPage();
  await site.goto(`${origin}/`);
  await site.waitForFunction(() => (window as any).keystone?.isInstalled, null, { timeout: 15_000 });
});

test.afterAll(async () => {
  await context?.close();
  server?.close();
});

test.beforeEach(async () => {
  // Every test starts with no request waiting and a full budget. Reading and writing the
  // extension's storage from its own page does not wake the worker.
  await popup.evaluate(() => chrome.storage.session.remove('rate_limit'));
  expect(await waitingRequests()).toEqual([]);
  // Every result the page gets, in order. A request settles once, so a second delivery of
  // the same result could not show up here; `signIn` below counts settlements per call.
  await site.evaluate(() => { (window as any).__results = []; });
});

type Result = { n: number; value?: SignedMessage; error?: string };

const newChallenge = () =>
  [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, '0')).join('');

/** The site calls signIn (call number `n`); the outcome lands in window.__results. */
async function signIn(n: number, challenge = newChallenge()): Promise<string> {
  await site.evaluate(([n, c]) => {
    const w = window as any;
    w.keystone.signIn(c).then(
      (value: unknown) => w.__results.push({ n, value }),
      (e: Error) => w.__results.push({ n, error: e.message }),
    );
  }, [n, challenge] as const);
  return challenge;
}

const results = () => site.evaluate(() => (window as any).__results as Result[]);
const resultCount = (n: number) => site.waitForFunction(n => (window as any).__results.length >= n, n);
const approvalWindows = () => context.pages().filter(p => p.url().includes('approval.html'));
const waitingRequests = () =>
  popup.evaluate(async () => Object.keys(await chrome.storage.session.get(null)).filter(k => k.startsWith('req_')));

async function nextWindow(act: () => Promise<unknown>): Promise<Page> {
  const opened = context.waitForEvent('page', p => p.url().includes('approval.html'));
  await act();
  const w = await opened;
  await w.waitForSelector('#content:not([hidden])');
  return w;
}

/** Stops the extension's worker, as Chrome does to an idle one, and waits until it is gone. */
async function stopWorker() {
  await expect.poll(() => worker?.runningStatus).toBe('running');
  await cdp.send('ServiceWorker.stopWorker', { versionId: worker!.versionId });
  await expect.poll(() => worker?.runningStatus).toBe('stopped');
}

test('two sign-ins at once: one window, and the second is refused', async () => {
  let challenge = '';
  const w = await nextWindow(async () => {
    // Both calls leave the page in the same task, before either can be answered.
    challenge = await site.evaluate(c => {
      const w = window as any;
      for (const n of [1, 2]) {
        w.keystone.signIn(n === 1 ? c : c.split('').reverse().join('')).then(
          (value: unknown) => w.__results.push({ n, value }),
          (e: Error) => w.__results.push({ n, error: e.message }),
        );
      }
      return c;
    }, newChallenge());
  });
  await resultCount(1);
  const refused = await results();
  expect(refused).toHaveLength(1);
  expect(refused[0].error).toMatch(/already waiting/);
  expect(approvalWindows()).toHaveLength(1);
  expect(await waitingRequests()).toHaveLength(1);

  // A third, later: still refused, still one window, and the window was not touched.
  await signIn(3);
  await resultCount(2);
  expect((await results())[1]).toEqual({ n: 3, error: expect.stringMatching(/already waiting/) });
  expect(approvalWindows()).toHaveLength(1);
  expect(w.isClosed()).toBe(false);

  // The request that got the window is still good: approving it signs it, and only it.
  const winner = refused[0].n === 1 ? 2 : 1;
  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
  await resultCount(3);
  const signed = (await results())[2];
  expect(signed.n).toBe(winner);
  expect(await verifySignIn(signed.value!, origin, winner === 1 ? challenge : challenge.split('').reverse().join(''))).toBe(pubkey);
  expect(await waitingRequests()).toEqual([]);
});

test('the worker is stopped while the window is open: Approve still signs, once', async () => {
  let challenge = '';
  const w = await nextWindow(async () => { challenge = await signIn(1); });
  const [key] = await waitingRequests();
  const requestId = key.slice('req_'.length);

  await stopWorker();
  await w.waitForTimeout(1100);
  expect(await results()).toEqual([]);
  expect(worker?.runningStatus).toBe('stopped');

  const closed = w.waitForEvent('close');
  await w.locator('#approve-btn').click();
  await closed;
  await resultCount(1);
  // It took a new worker to do that.
  expect(worker?.runningStatus).toBe('running');
  const all = await results();
  expect(all).toHaveLength(1);
  expect(await verifySignIn(all[0].value!, origin, challenge)).toBe(pubkey);

  // Nothing is left to approve again: a replayed Approve signs nothing and pushes nothing.
  expect(await waitingRequests()).toEqual([]);
  const replay = await popup.evaluate(
    id => chrome.runtime.sendMessage({ type: 'SIGN_APPROVED', requestId: id }),
    requestId,
  );
  expect(replay).toEqual({});
  await site.waitForTimeout(300);
  expect(await results()).toHaveLength(1);
  // And no signed result was kept anywhere.
  const stored = await popup.evaluate(async () =>
    JSON.stringify([await chrome.storage.session.get(null), await chrome.storage.local.get(null)]));
  expect(stored).not.toContain(all[0].value!.signature);
});

test('the worker is stopped, then the window is closed: the page is told No, nothing is signed', async () => {
  const w = await nextWindow(() => signIn(1));
  await stopWorker();
  expect(worker?.runningStatus).toBe('stopped');
  await w.close();
  await resultCount(1);
  expect(await results()).toEqual([{ n: 1, error: DENIED }]);
  expect(await waitingRequests()).toEqual([]);
});

test('after a Deny the site has no requests left for a while', async () => {
  const w = await nextWindow(() => signIn(1));
  const closed = w.waitForEvent('close');
  await w.locator('#deny-btn').click();
  await closed;
  await resultCount(1);
  expect(await results()).toEqual([{ n: 1, error: DENIED }]);

  await signIn(2);
  await resultCount(2);
  expect((await results())[1]).toEqual({ n: 2, error: expect.stringMatching(/too many requests from this site/) });
  expect(approvalWindows()).toHaveLength(0);
});

test('three sign-ins are let through, the fourth is refused', async () => {
  for (const n of [1, 2, 3]) {
    const w = await nextWindow(() => signIn(n));
    await w.waitForTimeout(1100);
    const closed = w.waitForEvent('close');
    await w.locator('#approve-btn').click();
    await closed;
    await resultCount(n);
  }
  expect((await results()).map(r => !!r.value)).toEqual([true, true, true]);
  await signIn(4);
  await resultCount(4);
  expect((await results())[3]).toEqual({ n: 4, error: expect.stringMatching(/too many requests from this site/) });
  expect(approvalWindows()).toHaveLength(0);
});
