// Adding a device, end to end (docs/PAIRING.md): the built extension in Chromium, a front
// desk built on keystone-core's own PairingSession (src/test/fake-desk.ts) behind an http
// server, the real relay binary (relay/), and a phone on the same WebAssembly
// (src/test/fake-phone.ts) that reads the QR code off the popup's canvas and answers through
// the relay.
//
// Loads dist/ into Playwright's Chromium. Run `npm run build:dev` first: the test site and
// the relay are on this machine, which only the development build may reach. `npm run
// test:e2e` builds the relay (cargo build -p keystone-relay) before the tests.
//
// The popup is opened as a window of its own: Playwright cannot open the toolbar popup. The
// worker finds the site by the active tab of the last focused browser window, as it does for
// the real popup.
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { resolve } from 'node:path';
import { test, expect, chromium, type BrowserContext, type Page, type Worker } from '@playwright/test';
import jsQR from 'jsqr';
import { keyFingerprint } from '../../wasm/js/keystone-core';
import { FakeDesk } from '../src/test/fake-desk';
import { phoneAnswer, type PhoneAnswer } from '../src/test/fake-phone';

const DIST = resolve(__dirname, '../dist');
const RELAY_BIN = resolve(__dirname, '../../target/debug/keystone-relay');
const PASSWORD = 'correct horse battery';
const HEADED = !!process.env.E2E_HEADED;
const UNSUPPORTED = 'This site does not support secure device pairing yet';

let context: BrowserContext;
let sw: Worker;
let extensionId: string;
let relayProcess: ChildProcess;
let relayUrl: string;
let pubkey: string;
let site: Page;

interface Site { server: Server; origin: string; desk: FakeDesk }
let desk: Site;
let old: Site;

const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>(r => s.listen(0, '127.0.0.1', r));
  const { port } = s.address() as AddressInfo;
  await new Promise(r => s.close(r));
  return port;
}

async function listening(port: number): Promise<void> {
  for (let i = 0; i < 100; i++) {
    const up = await new Promise<boolean>(r => {
      const c = connect(port, '127.0.0.1');
      c.once('connect', () => { c.destroy(); r(true); });
      c.once('error', () => r(false));
    });
    if (up) return;
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error('the relay did not start');
}

// A front desk on http://localhost: a page, and the pairing endpoints.
async function startSite(noPairing: boolean): Promise<Site> {
  const s: Partial<Site> = {};
  const server = createServer((q, r) => {
    const chunks: Buffer[] = [];
    q.on('data', c => chunks.push(c as Buffer));
    q.on('end', () => {
      if (!q.url?.startsWith('/api/')) {
        r.setHeader('content-type', 'text/html');
        r.end('<!doctype html><title>Front desk</title><h1>Front desk</h1>');
        return;
      }
      void s.desk!.handle(q.method ?? 'GET', q.url, Buffer.concat(chunks).toString('utf8')).then(reply => {
        r.statusCode = reply.status;
        r.setHeader('content-type', 'application/json');
        r.end(JSON.stringify(reply.body));
      });
    });
  });
  await new Promise<void>(r => server.listen(0, 'localhost', r));
  const origin = `http://localhost:${(server.address() as AddressInfo).port}`;
  s.server = server;
  s.origin = origin;
  s.desk = new FakeDesk({ origin, relay: relayUrl, serviceSeed: random(32), noPairing });
  return s as Site;
}

test.beforeAll(async () => {
  expect(existsSync(RELAY_BIN), `${RELAY_BIN}: run cargo build -p keystone-relay`).toBe(true);
  const port = await freePort();
  relayProcess = spawn(RELAY_BIN, [], {
    env: { ...process.env, KEYSTONE_RELAY_BIND: `127.0.0.1:${port}` },
    stdio: 'ignore',
  });
  await listening(port);
  relayUrl = `ws://127.0.0.1:${port}/ws`;

  desk = await startSite(false);
  old = await startSite(true);

  context = await chromium.launchPersistentContext('', {
    channel: 'chromium',
    headless: !HEADED,
    args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
  });
  sw = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  extensionId = new URL(sw.url()).host;

  const setupPage = await context.newPage();
  await setupPage.goto(`chrome-extension://${extensionId}/popup.html`);
  const setup = await setupPage.evaluate(
    pw => chrome.runtime.sendMessage({ type: 'SETUP_GENERATE', password: pw }),
    PASSWORD,
  ) as { ok: boolean; pubkeyHex: string };
  expect(setup.ok).toBe(true);
  pubkey = setup.pubkeyHex;
  await setupPage.close();
  desk.desk.accounts.set('account-1', [pubkey]);
  old.desk.accounts.set('account-1', [pubkey]);

  // The tab the person is looking at.
  site = await context.newPage();
  await site.goto(`${desk.origin}/`);
  await site.bringToFront();
});

test.afterAll(async () => {
  await context?.close();
  desk?.server.close();
  old?.server.close();
  relayProcess?.kill();
});

test.beforeEach(async () => {
  desk.desk.calls.length = 0;
  old.desk.calls.length = 0;
});

// Opens the extension's popup page in a window of its own, as a fresh popup each time.
async function openPopup(): Promise<Page> {
  const opened = context.waitForEvent('page', p => p.url().includes('popup.html'));
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
  await worker.evaluate(async () => {
    await chrome.windows.create({ url: chrome.runtime.getURL('popup.html'), type: 'popup', width: 500, height: 640 });
  });
  const popup = await opened;
  await popup.waitForLoadState();
  await expect(popup.locator('#pair')).toBeVisible();
  return popup;
}

const pairingStored = (page: Page) =>
  page.evaluate(async () => Object.keys(await chrome.storage.session.get('pairing')).length > 0);

// Reads the QR code off the canvas, as a camera would.
async function scan(popup: Page): Promise<{ text: string; width: number; shown: number }> {
  await expect(popup.locator('#p-waiting')).toBeVisible();
  const picture = await popup.evaluate(() => {
    const c = document.getElementById('p-qr') as HTMLCanvasElement;
    const d = c.getContext('2d')!.getImageData(0, 0, c.width, c.height);
    return { width: c.width, height: c.height, shown: c.getBoundingClientRect().width, data: Array.from(d.data) };
  });
  const read = jsQR(new Uint8ClampedArray(picture.data), picture.width, picture.height);
  expect(read, 'the QR code on the canvas scans').not.toBeNull();
  return { text: read!.data, width: picture.width, shown: picture.shown };
}

// The phone joins the relay's room with its secret and sends the bare envelope.
function send(phone: PhoneAnswer): Promise<number> {
  return site.evaluate(
    ({ url, secret, envelope }) =>
      new Promise<number>(done => {
        const ws = new WebSocket(url);
        ws.onopen = () => {
          ws.send(JSON.stringify({ type: 'ks_join', role: 'phone', secret }));
          ws.send(envelope);
        };
        ws.onclose = e => done(e.code);
      }),
    { url: `${phone.relay}/${phone.pairingId}`, secret: phone.relaySecret, envelope: phone.envelope },
  );
}

async function start(popup: Page) {
  await expect(popup.locator('#p-site')).toContainText(desk.origin);
  await popup.locator('#p-start').click();
}

const posted = (name: string) => desk.desk.calls.filter(c => c.path.endsWith(`/pair/${name}`));

test('the whole flow: scan, answer with the popup closed, type the phone’s code, one key added', async () => {
  const startedAt = Date.now();
  let popup = await openPopup();
  await start(popup);

  const qr = await scan(popup);
  // 300 px or more, in the picture and on the screen.
  expect(qr.width).toBeGreaterThanOrEqual(300);
  expect(qr.shown).toBeGreaterThanOrEqual(300);
  const code = JSON.parse(qr.text);
  expect(Object.keys(code)).toEqual(['type', 'v', 'request', 'epk', 'relaySecret']);
  expect(code).toMatchObject({ type: 'ks_pair', v: 1 });
  expect(code.request.author).toBe(desk.desk.serviceKey);

  // The popup goes away. The worker goes on waiting.
  await popup.close();
  expect(context.pages().some(p => p.url().includes('popup.html'))).toBe(false);

  const phoneSeed = random(32);
  const phone = await phoneAnswer(qr.text, phoneSeed);
  expect(JSON.parse(code.request.content)).toMatchObject({
    purpose: 'pair', origin: desk.origin, relay: relayUrl, pairing_id: phone.pairingId, channel: phone.pairingId,
  });
  // 1000: the relay took the answer.
  expect(await send(phone)).toBe(1000);
  await expect.poll(() => posted('claim').map(c => c.status)).toEqual([200]);
  // Handed in; nothing added yet.
  expect(desk.desk.keys()).toEqual([pubkey]);

  // Opened again: the new key's fingerprint, the phone's own, and an input. No code.
  popup = await openPopup();
  await expect(popup.locator('#p-claimed')).toBeVisible();
  const shownAt = Date.now();
  await expect(popup.locator('#p-fingerprint')).toHaveText(phone.fingerprint);
  expect(phone.fingerprint).toBe(await keyFingerprint(phone.pubkey));
  expect(await popup.locator('#p-code').inputValue()).toBe('');
  expect(await popup.locator('body').innerText()).not.toContain(phone.code);
  expect(await popup.evaluate(() => document.activeElement?.id ?? '')).not.toBe('p-code');

  // Confirm does not work in the first second, by key or by click.
  await popup.locator('#p-code').fill(phone.code);
  await popup.locator('#p-code').press('Enter');
  await popup.locator('#p-confirm').click({ force: true, timeout: 200 }).catch(() => {});
  if (Date.now() - shownAt < 900) expect(posted('confirm')).toHaveLength(0);

  await expect(popup.locator('#p-confirm')).toBeEnabled();
  expect(Date.now() - shownAt).toBeGreaterThanOrEqual(1000);
  await popup.locator('#p-confirm').click();

  await expect(popup.locator('#p-result')).toBeVisible();
  await expect(popup.locator('#p-result')).toHaveAttribute('data-outcome', 'added');
  await expect(popup.locator('#p-result-text')).toContainText(phone.fingerprint);
  const took = Date.now() - startedAt;

  // The key was added once, to the right account, and the pairing is gone everywhere.
  expect(desk.desk.keys()).toEqual([pubkey, phone.pubkey]);
  expect(desk.desk.events).toHaveLength(1);
  expect(desk.desk.events[0]).toMatchObject({ account: 'account-1', origin: desk.origin, fingerprint: phone.fingerprint });
  expect(desk.desk.sessions.size).toBe(0);
  expect(posted('confirm').map(c => c.status)).toEqual([200]);
  expect((posted('confirm')[0]!.body as { code: string }).code).toBe(phone.code);
  expect(await pairingStored(popup)).toBe(false);
  expect(desk.desk.calls.map(c => `${c.method} ${c.path}`)).toEqual([
    'GET /api/auth/keystone',
    'POST /api/auth/keystone/pair/init',
    'POST /api/auth/keystone/pair/claim',
    'POST /api/auth/keystone/pair/confirm',
  ]);
  // Ruling Q7: how the whole flow sits inside the pairing's 120 seconds, with no person in it.
  console.log(`pairing, start to added: ${took} ms of 120000`);
  expect(took).toBeLessThan(60_000);
  await popup.close();
});

test('a wrong code three times ends the pairing: the right code is then too late, no key added', async () => {
  const before = desk.desk.keys();
  const popup = await openPopup();
  await start(popup);
  const qr = await scan(popup);
  const phone = await phoneAnswer(qr.text, random(32));
  expect(await send(phone)).toBe(1000);
  await expect(popup.locator('#p-claimed')).toBeVisible();
  await expect(popup.locator('#p-fingerprint')).toHaveText(phone.fingerprint);

  const wrong = phone.code === '111111' ? '222222' : '111111';
  for (let n = 1; n <= 3; n++) {
    await popup.locator('#p-code').fill(wrong);
    await expect(popup.locator('#p-confirm')).toBeEnabled();
    await popup.locator('#p-confirm').click();
    await expect.poll(() => posted('confirm').length).toBe(n);
    if (n < 3) {
      await expect(popup.locator('#p-error')).toContainText(`${n} of 3`);
      // Asked again: the input is cleared and Confirm waits another second.
      expect(await popup.locator('#p-code').inputValue()).toBe('');
      await expect(popup.locator('#p-claimed')).toBeVisible();
    }
  }
  await expect(popup.locator('#p-result')).toBeVisible();
  await expect(popup.locator('#p-result')).toHaveAttribute('data-outcome', 'failed');
  await expect(popup.locator('#p-claimed')).toBeHidden();
  expect(posted('confirm').map(c => c.status)).toEqual([403, 403, 403]);

  // Burned on both sides. The right code has nowhere to go.
  expect(desk.desk.sessions.size).toBe(0);
  expect(await pairingStored(popup)).toBe(false);
  const late = await popup.evaluate(
    code => chrome.runtime.sendMessage({ type: 'PAIR_CONFIRM', code }),
    phone.code,
  ) as { stage: string };
  expect(late.stage).toBe('idle');
  expect(posted('confirm')).toHaveLength(3);
  expect(desk.desk.keys()).toEqual(before);
  expect(desk.desk.keys()).not.toContain(phone.pubkey);
  await popup.locator('#p-dismiss').click();
  await popup.close();
});

test('Cancel ends the pairing at the site and clears it; the code scanned before is dead', async () => {
  const before = desk.desk.keys();
  const popup = await openPopup();
  await start(popup);
  const qr = await scan(popup);
  expect(await pairingStored(popup)).toBe(true);
  await popup.locator('#p-cancel').click();
  await expect(popup.locator('#p-idle')).toBeVisible();
  await expect.poll(() => posted('cancel').map(c => c.status)).toEqual([200]);
  expect(desk.desk.sessions.size).toBe(0);
  expect(await pairingStored(popup)).toBe(false);

  // A phone that answers now reaches nobody: no claim is handed in.
  const phone = await phoneAnswer(qr.text, random(32));
  await send(phone);
  await popup.waitForTimeout(500);
  expect(posted('claim')).toHaveLength(0);
  expect(desk.desk.keys()).toEqual(before);
  await popup.close();
});

test('a site without pair/init: said plainly, and no older flow is tried', async () => {
  await site.goto(`${old.origin}/`);
  await site.bringToFront();
  const popup = await openPopup();
  await expect(popup.locator('#p-site')).toContainText(old.origin);
  await popup.locator('#p-start').click();
  await expect(popup.locator('#p-error')).toHaveText(UNSUPPORTED);
  await expect(popup.locator('#p-idle')).toBeVisible();
  await expect(popup.locator('#p-waiting')).toBeHidden();
  await popup.waitForTimeout(500);
  // The sign-in challenge and pair/init, and nothing after the 404.
  expect(old.desk.calls.map(c => `${c.method} ${c.path} ${c.status}`)).toEqual([
    'GET /api/auth/keystone 200',
    'POST /api/auth/keystone/pair/init 404',
  ]);
  expect(await pairingStored(popup)).toBe(false);
  expect(old.desk.keys()).toEqual([pubkey]);
  await popup.close();
  await site.goto(`${desk.origin}/`);
});
