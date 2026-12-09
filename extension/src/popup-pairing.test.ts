// @vitest-environment happy-dom
// Adding a device, in the popup (src/popup-pairing.ts): what it shows at each stage, that it
// never shows the code, that the QR code is drawn at 300 px or more, and that Confirm follows
// the approval gate: no autofocus, armed after a full second, re-armed on focus, and only for
// the person's own clicks.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';
import type { PairView } from './pair-flow';

const HTML = readFileSync(resolve(__dirname, '../popup.html'), 'utf8');
const PUB = 'cd'.repeat(32);
const A = 'https://desk.example.com';
const RELAY = 'wss://relay.example.com/ws';
const RELAY_ORIGIN = 'https://relay.example.com';
const SOON = () => Math.floor(Date.now() / 1000) + 100;

const fake = installFakeChrome();
const el = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const sent = (type: string) =>
  fake.chrome.runtime.sendMessage.mock.calls.map(c => c[0]).filter(m => m['type'] === type);

let view: PairView;
let confirmAnswer: (() => unknown) | null;

const IDLE: PairView = { stage: 'idle', site: { origin: A, relayOrigin: null }, result: null };
const qr = (size: number) => ({ size, modules: '10'.repeat((size * size) / 2 + 1).slice(0, size * size) });

async function openPopup(first: PairView, reachable: string[] = []) {
  view = first;
  confirmAnswer = null;
  document.documentElement.innerHTML = HTML.replace(/<!DOCTYPE html>|<html[^>]*>|<\/html>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '');
  fake.granted.clear();
  for (const origin of reachable) fake.granted.add(`${origin}/*`);
  fake.chrome.permissions.request.mockClear();
  fake.chrome.runtime.sendMessage.mockReset();
  fake.chrome.runtime.sendMessage.mockImplementation(async (msg: Record<string, unknown>) => {
    switch (msg['type']) {
      case 'CHECK_SETUP': return { hasKey: true };
      case 'GET_SESSION_STATUS': return { locked: false };
      case 'GET_PUBKEY': return { pubkey: PUB };
      case 'PAIR_CONFIRM': return confirmAnswer ? confirmAnswer() : view;
      default: return String(msg['type']).startsWith('PAIR_') ? view : {};
    }
  });
  vi.resetModules();
  await import('./popup');
  await vi.advanceTimersByTimeAsync(20);
}

beforeEach(() => {
  vi.useFakeTimers();
  // The gate measures with performance.now; under fake timers the faked clock is Date.
  vi.spyOn(performance, 'now').mockImplementation(() => Date.now());
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('idle', () => {
  it('offers to add a device on the site in the current tab', async () => {
    await openPopup(IDLE);
    expect(el('pair').hidden).toBe(false);
    expect(el('p-site').textContent).toContain(A);
    expect(el<HTMLButtonElement>('p-start').disabled).toBe(false);
    expect(el('p-active').hidden).toBe(true);
  });

  it('offers nothing where no device can be added', async () => {
    await openPopup({ stage: 'idle', site: null, result: null });
    expect(el('p-start').hidden).toBe(true);
    expect(el<HTMLButtonElement>('p-start').disabled).toBe(true);
  });

  it('a click that is not the person’s own starts nothing and asks for no permission', async () => {
    await openPopup(IDLE);
    el('p-start').click();
    await vi.advanceTimersByTimeAsync(20);
    expect(sent('PAIR_START')).toHaveLength(0);
    expect(fake.chrome.permissions.request).not.toHaveBeenCalled();
  });

  it('shows how the last pairing ended', async () => {
    await openPopup({
      stage: 'idle', site: { origin: A, relayOrigin: null },
      result: { origin: A, outcome: 'added', message: 'The new device was added.', fingerprint: '1a2b 3c4d 5e6f 7a8b 9c0d', at: Date.now() },
    });
    expect(el('p-result').hidden).toBe(false);
    expect(el('p-result-text').textContent).toContain('1a2b 3c4d 5e6f 7a8b 9c0d');
  });
});

describe('the relay step', () => {
  const RELAY_VIEW: PairView = {
    stage: 'relay', origin: A, service: 'Front desk', relay: RELAY, relayOrigin: RELAY_ORIGIN,
    relayChanged: false, pinnedRelay: null, expiresAt: 0,
  };

  it('a relay the extension may already reach is passed on once, without a question', async () => {
    await openPopup({ ...RELAY_VIEW, expiresAt: SOON() }, [RELAY_ORIGIN]);
    await vi.advanceTimersByTimeAsync(2500);
    expect(sent('PAIR_CONTINUE')).toEqual([{ type: 'PAIR_CONTINUE', relay: RELAY }]);
  });

  it('a relay it may not reach yet waits for the person', async () => {
    await openPopup({ ...RELAY_VIEW, expiresAt: SOON() });
    await vi.advanceTimersByTimeAsync(2500);
    expect(sent('PAIR_CONTINUE')).toHaveLength(0);
    expect(el('p-relay').hidden).toBe(false);
    expect(el('p-relay-text').textContent).toContain(RELAY_ORIGIN);
    expect(el('p-relay-warning').hidden).toBe(true);
  });

  it('a changed relay is shown, old and new, and is never passed on by itself', async () => {
    await openPopup(
      { ...RELAY_VIEW, relayChanged: true, pinnedRelay: 'wss://old-relay.example.com/ws', expiresAt: SOON() },
      [RELAY_ORIGIN],
    );
    expect(el('p-relay-warning').hidden).toBe(false);
    expect(el('p-relay-warning').textContent).toContain('wss://old-relay.example.com/ws');
    expect(el('p-relay-warning').textContent).toContain(RELAY);
    // Continue is gated like Approve: off for the first second, and deaf to scripted clicks.
    expect(el<HTMLButtonElement>('p-continue').disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(1100);
    expect(el<HTMLButtonElement>('p-continue').disabled).toBe(false);
    el('p-continue').click();
    await vi.advanceTimersByTimeAsync(1500);
    expect(sent('PAIR_CONTINUE')).toHaveLength(0);
  });
});

describe('waiting for the phone', () => {
  it('draws the QR code at 300 px or more, whole modules, with a quiet zone', async () => {
    for (const size of [21, 57, 125, 177]) {
      await openPopup({ stage: 'waiting', origin: A, service: 'Front desk', qr: qr(size), expiresAt: SOON() });
      const canvas = el<HTMLCanvasElement>('p-qr');
      expect(canvas.width, String(size)).toBeGreaterThanOrEqual(300);
      expect(canvas.height).toBe(canvas.width);
      expect(canvas.width % (size + 8)).toBe(0);
      expect(canvas.width / (size + 8)).toBeGreaterThanOrEqual(3);
      expect(el('p-waiting').hidden).toBe(false);
      expect(document.body.classList.contains('pairing-qr')).toBe(true);
    }
  });

  it('Cancel tells the worker', async () => {
    await openPopup({ stage: 'waiting', origin: A, service: 'Front desk', qr: qr(21), expiresAt: SOON() });
    view = IDLE;
    el('p-cancel').click();
    await vi.advanceTimersByTimeAsync(20);
    expect(sent('PAIR_CANCEL')).toHaveLength(1);
    expect(el('p-idle').hidden).toBe(false);
  });
});

describe('the code', () => {
  const CLAIMED = (): PairView => ({
    stage: 'claimed', origin: A, service: 'Front desk', fingerprint: '1a2b 3c4d 5e6f 7a8b 9c0d',
    wrongCodes: 0, expiresAt: SOON(),
  });

  it('shows the new key’s fingerprint and an empty input: never a code', async () => {
    await openPopup(CLAIMED());
    expect(el('p-claimed').hidden).toBe(false);
    expect(el('p-fingerprint').textContent).toBe('1a2b 3c4d 5e6f 7a8b 9c0d');
    const input = el<HTMLInputElement>('p-code');
    expect(input.tagName).toBe('INPUT');
    expect(input.value).toBe('');
    expect(input.maxLength).toBe(6);
    // No run of six digits anywhere on the page but the placeholder of zeros.
    expect(el('pair').textContent).not.toMatch(/[0-9]{6}/);
  });

  it('nothing in the pairing section takes focus by itself', () => {
    document.documentElement.innerHTML = HTML.replace(/<script[\s\S]*?<\/script>/gi, '');
    expect(el('pair').querySelectorAll('[autofocus]')).toHaveLength(0);
    expect(el('p-code').hasAttribute('autofocus')).toBe(false);
    expect(el<HTMLButtonElement>('p-confirm').disabled).toBe(true);
    expect(el<HTMLButtonElement>('p-continue').disabled).toBe(true);
  });

  it('Confirm is off for a full second, off again on blur, and a full second after focus', async () => {
    await openPopup(CLAIMED());
    const confirm = el<HTMLButtonElement>('p-confirm');
    expect(document.activeElement).not.toBe(el('p-code'));
    expect(confirm.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(900);
    expect(confirm.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(200);
    expect(confirm.disabled).toBe(false);

    window.dispatchEvent(new Event('blur'));
    expect(confirm.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(3000);
    expect(confirm.disabled).toBe(true);

    window.dispatchEvent(new Event('focus'));
    expect(confirm.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(900);
    expect(confirm.disabled).toBe(true);
    await vi.advanceTimersByTimeAsync(200);
    expect(confirm.disabled).toBe(false);
  });

  it('a scripted click or key never confirms, armed or not', async () => {
    await openPopup(CLAIMED());
    el<HTMLInputElement>('p-code').value = '123456';
    await vi.advanceTimersByTimeAsync(1500);
    expect(el<HTMLButtonElement>('p-confirm').disabled).toBe(false);
    el('p-confirm').click();
    el('p-code').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await vi.advanceTimersByTimeAsync(50);
    expect(sent('PAIR_CONFIRM')).toHaveLength(0);
  });

  it('keeps what the person is typing while it follows the worker', async () => {
    await openPopup(CLAIMED());
    el<HTMLInputElement>('p-code').value = '123';
    await vi.advanceTimersByTimeAsync(3000);
    expect(sent('PAIR_STATUS').length).toBeGreaterThan(2);
    expect(el<HTMLInputElement>('p-code').value).toBe('123');
  });
});

describe('what a site supplies is shown as text', () => {
  it('a service name with markup in it makes no element', async () => {
    await openPopup({
      stage: 'relay', origin: A, service: '<img src=x onerror=alert(1)>', relay: RELAY, relayOrigin: RELAY_ORIGIN,
      relayChanged: true, pinnedRelay: '<b>old</b>', expiresAt: SOON(),
    });
    expect(el('pair').querySelector('img')).toBeNull();
    expect(el('pair').querySelector('b')).toBeNull();
    expect(el('p-relay-text').textContent).toContain('<img src=x onerror=alert(1)>');
  });
});
