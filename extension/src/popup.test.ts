// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';

const HTML = readFileSync(resolve(__dirname, '../popup.html'), 'utf8');
const PRIV = 'ab'.repeat(32);
const PUB = 'cd'.repeat(32);

const fake = installFakeChrome();
const writeText = vi.fn(async (_t: string) => {});
Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });

const settle = () => new Promise(r => setTimeout(r, 0));
const el = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const sentTypes = () => fake.chrome.runtime.sendMessage.mock.calls.map(c => c[0]['type']);

async function openPopup() {
  // The page without its script tag; the script is imported below so the test controls it.
  document.documentElement.innerHTML = HTML.replace(/<!DOCTYPE html>|<html[^>]*>|<\/html>/gi, '')
    .replace(/<script[\s\S]*?<\/script>/gi, '');
  fake.chrome.runtime.sendMessage.mockReset();
  fake.chrome.runtime.sendMessage.mockImplementation(async (msg: Record<string, unknown>) => {
    switch (msg['type']) {
      case 'CHECK_SETUP': return { hasKey: false };
      case 'SETUP_GENERATE': return { ok: true, pubkeyHex: PUB, privkeyHex: PRIV };
      case 'GET_PUBKEY': return { pubkey: PUB };
      default: return {};
    }
  });
  writeText.mockClear();
  vi.resetModules();
  await import('./popup');
  await settle();
}

function type(id: string, value: string) {
  const input = el<HTMLInputElement>(id);
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function setUpNewKey() {
  type('s-pw', 'correct horse battery');
  type('s-pw2', 'correct horse battery');
  el('s-submit').click();
  await settle();
  expect(el('v-backup').hidden).toBe(false);
}

describe('popup setup: password', () => {
  beforeEach(openPopup);

  it('refuses a password under 12 characters without asking the worker', async () => {
    type('s-pw', 'a'.repeat(11));
    type('s-pw2', 'a'.repeat(11));
    el('s-submit').click();
    await settle();
    expect(el('s-error').textContent).toMatch(/at least 12/);
    expect(sentTypes()).not.toContain('SETUP_GENERATE');
    expect(sentTypes()).not.toContain('SETUP_IMPORT');
  });

  it('counts code points: 11 emoji are refused', async () => {
    type('s-pw', '\u{1F511}'.repeat(11));
    type('s-pw2', '\u{1F511}'.repeat(11));
    el('s-submit').click();
    await settle();
    expect(el('s-error').textContent).toMatch(/at least 12/);
    expect(sentTypes()).not.toContain('SETUP_GENERATE');
  });

  it('sends the password exactly as typed', async () => {
    const pw = '  é twelve chars  ';
    type('s-pw', pw);
    type('s-pw2', pw);
    el('s-submit').click();
    await settle();
    const call = fake.chrome.runtime.sendMessage.mock.calls.find(c => c[0]['type'] === 'SETUP_GENERATE');
    expect(call?.[0]['password']).toBe(pw);
  });

  it('shows a strength meter that follows the typing', () => {
    const meter = el('s-strength');
    expect(meter).not.toBeNull();
    type('s-pw', 'short');
    expect(meter.textContent).toMatch(/too short/i);
    const weak = Number(meter.dataset['score']);
    type('s-pw', 'fT9#qL2@wZ5!vB8$');
    expect(Number(meter.dataset['score'])).toBeGreaterThan(weak);
    expect(meter.textContent).not.toMatch(/too short/i);
  });
});

describe('popup setup: backup key', () => {
  beforeEach(openPopup);

  it('is masked by default', async () => {
    await setUpNewKey();
    expect(el('backup-key').textContent).not.toContain(PRIV);
    expect(document.body.innerHTML).not.toContain(PRIV);
  });

  it('Reveal shows it and Hide masks it again', async () => {
    await setUpNewKey();
    el('backup-reveal').click();
    expect(el('backup-key').textContent).toBe(PRIV);
    el('backup-reveal').click();
    expect(el('backup-key').textContent).not.toContain(PRIV);
  });

  it('Copy puts the key on the clipboard without revealing it', async () => {
    await setUpNewKey();
    el('backup-copy').click();
    await settle();
    expect(writeText).toHaveBeenCalledWith(PRIV);
    expect(el('backup-key').textContent).not.toContain(PRIV);
  });

  it('Continue clears it, and Reveal or Copy afterwards give nothing', async () => {
    await setUpNewKey();
    el('backup-reveal').click();
    el('backup-done').click();
    await settle();
    expect(el('v-main').hidden).toBe(false);
    expect(document.body.innerHTML).not.toContain(PRIV);
    el('backup-reveal').click();
    el('backup-copy').click();
    await settle();
    expect(document.body.innerHTML).not.toContain(PRIV);
    expect(writeText).not.toHaveBeenCalled();
  });

  it('pagehide clears it', async () => {
    await setUpNewKey();
    el('backup-reveal').click();
    window.dispatchEvent(new Event('pagehide'));
    expect(document.body.innerHTML).not.toContain(PRIV);
    el('backup-copy').click();
    await settle();
    expect(writeText).not.toHaveBeenCalled();
  });

  it('is not select-all on click', () => {
    const css = HTML.match(/\.backup-key\s*\{[^}]*\}/)?.[0] ?? '';
    expect(css).not.toBe('');
    expect(css).not.toMatch(/user-select\s*:\s*all/);
  });
});

describe('popup: connected sites', () => {
  const A = 'https://desk.example.com';
  const B = 'https://other.example.com';
  let sites: { origin: string; since: number }[];

  async function openMain() {
    document.documentElement.innerHTML = HTML.replace(/<!DOCTYPE html>|<html[^>]*>|<\/html>/gi, '')
      .replace(/<script[\s\S]*?<\/script>/gi, '');
    fake.chrome.runtime.sendMessage.mockReset();
    fake.chrome.runtime.sendMessage.mockImplementation(async (msg: Record<string, unknown>) => {
      switch (msg['type']) {
        case 'CHECK_SETUP': return { hasKey: true };
        case 'GET_SESSION_STATUS': return { locked: false };
        case 'GET_PUBKEY': return { pubkey: PUB };
        case 'LIST_CONNECTIONS': return { connections: sites };
        case 'REVOKE_CONNECTION':
          sites = sites.filter(s => s.origin !== msg['origin']);
          return { ok: true };
        default: return {};
      }
    });
    vi.resetModules();
    await import('./popup');
    await settle();
    await settle();
  }
  const rows = () => Array.from(el('c-list').querySelectorAll('li'));

  beforeEach(() => {
    sites = [{ origin: A, since: 1_800_000_000 }, { origin: B, since: 1_800_000_500 }];
  });

  it('the main view lists each connected site with a Disconnect button', async () => {
    await openMain();
    expect(el('v-main').hidden).toBe(false);
    expect(rows().map(r => r.querySelector('.site-origin')?.textContent)).toEqual([A, B]);
    expect(rows().every(r => r.querySelector('button')?.textContent === 'Disconnect')).toBe(true);
    expect(el('c-none').hidden).toBe(true);
  });

  it('says so when no site is connected', async () => {
    sites = [];
    await openMain();
    expect(rows()).toEqual([]);
    expect(el('c-none').hidden).toBe(false);
  });

  it('Disconnect revokes that site and takes it off the list', async () => {
    await openMain();
    rows()[0].querySelector('button')!.click();
    await settle();
    await settle();
    expect(fake.chrome.runtime.sendMessage).toHaveBeenCalledWith({ type: 'REVOKE_CONNECTION', origin: A });
    expect(rows().map(r => r.querySelector('.site-origin')?.textContent)).toEqual([B]);
  });

  it('a site name is shown as text, never as markup', async () => {
    sites = [{ origin: 'https://<img src=x onerror=alert(1)>.example.com', since: 1 }];
    await openMain();
    expect(el('c-list').querySelector('img')).toBeNull();
    expect(rows()[0].querySelector('.site-origin')?.textContent).toBe(sites[0].origin);
  });

  it('a list that is not a list shows nothing', async () => {
    sites = 'nope' as unknown as typeof sites;
    await openMain();
    expect(rows()).toEqual([]);
    expect(el('c-none').hidden).toBe(false);
  });
});
