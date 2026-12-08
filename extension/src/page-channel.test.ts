// The page ↔ extension channel (inject.ts in the page's world, content.ts in the isolated
// world). Signed results must reach the caller and no other script on the page: after a
// one-time handshake every request and reply goes over a private MessagePort, never the
// window message bus that any script on the page can listen to.
//
// The window here is a stand-in that behaves like a browser window for this purpose:
// postMessage honours the target origin, delivers asynchronously with `source` set to the
// window, and hands over transferred ports. The ports are Node's real MessageChannel.
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';

const ORIGIN = 'https://desk.example.com';
const SIGNED = { author: 'aa'.repeat(32), content: '{}', content_hash: 'bb'.repeat(32), signature: 'cc'.repeat(64) };

class FakeWindow extends EventTarget {
  location = { origin: ORIGIN };
  // Every message event dispatched on this window, as a listener added by a page script sees it
  // only if no earlier listener stopped it; `bus` records them all, before any listener runs.
  bus: unknown[] = [];
  postMessage(data: unknown, targetOrigin: string, transfer: MessagePort[] = []) {
    const ok = targetOrigin === '*' || targetOrigin === '/' || targetOrigin === this.location.origin;
    if (!ok) return;
    setTimeout(() => {
      this.bus.push(data);
      const ev = new Event('message');
      Object.defineProperties(ev, {
        data: { value: data },
        origin: { value: this.location.origin },
        source: { value: this },
        ports: { value: Object.freeze([...transfer]) },
      });
      this.dispatchEvent(ev);
    }, 0);
  }
}

type Keystone = {
  isInstalled: boolean;
  getPublicKey(): Promise<string | null>;
  signIn(challenge: string): Promise<unknown>;
  approve(request: unknown): Promise<unknown>;
};

const fake = installFakeChrome();
let win: FakeWindow;
const opened: MessagePort[] = [];
const settle = () => new Promise(r => setTimeout(r, 20));
const keystone = () => (win as unknown as { keystone: Keystone }).keystone;

// Each test gets a fresh copy of each script, run as Chrome runs it: once, at load. They are
// plain scripts, not modules, so the path is a string to keep TypeScript from asking for exports.
const CONTENT: string = './content';
const INJECT: string = './inject';
async function loadContent() {
  await import(CONTENT);
}
async function loadInject() {
  await import(INJECT);
}

beforeEach(() => {
  vi.resetModules();
  win = new FakeWindow();
  (globalThis as unknown as { window: unknown }).window = win;
  fake.chrome.runtime.sendMessage.mockReset();
  fake.chrome.runtime.sendMessage.mockImplementation(async (msg: Record<string, unknown>) => {
    switch (msg['type']) {
      case 'GET_PUBKEY': return { pubkey: 'dd'.repeat(32) };
      case 'SIGN_IN_REQUEST': return { signed: SIGNED };
      case 'APPROVE_REQUEST': return { error: 'User denied the request' };
      default: return {};
    }
  });
  // Track every MessageChannel so the test can close what the code leaves open.
  const Real = MessageChannel;
  vi.stubGlobal('MessageChannel', class extends Real {
    constructor() { super(); opened.push(this.port1, this.port2); }
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  for (const p of opened.splice(0)) p.close();
});

describe('handshake', () => {
  it('content.ts loaded first: inject.ts becomes ready and signs over the port', async () => {
    await loadContent();
    await loadInject();
    await settle();
    await expect(keystone().signIn('ab'.repeat(16))).resolves.toEqual(SIGNED);
    expect(fake.chrome.runtime.sendMessage).toHaveBeenCalledWith({ type: 'SIGN_IN_REQUEST', challenge: 'ab'.repeat(16) });
  });

  it('inject.ts rejects calls before the handshake with "Keystone not ready"', async () => {
    await loadInject();
    await settle();
    await expect(keystone().signIn('ab'.repeat(16))).rejects.toThrow('Keystone not ready');
    await expect(keystone().getPublicKey()).rejects.toThrow('Keystone not ready');
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();
  });

  it('if inject.ts ran before content.ts the hello is lost: why the manifest lists content.ts first', async () => {
    await loadInject();
    await settle();
    await loadContent();
    await settle();
    await expect(keystone().signIn('ab'.repeat(16))).rejects.toThrow('Keystone not ready');
  });

  it('posts the hello once, to this origin only, never to "*"', async () => {
    const post = vi.spyOn(win, 'postMessage');
    await loadContent();
    await loadInject();
    await settle();
    await keystone().signIn('ab'.repeat(16));
    await keystone().getPublicKey();
    expect(post).toHaveBeenCalledTimes(1);
    expect(post.mock.calls[0][1]).toBe(ORIGIN);
    expect(post.mock.calls[0][2]).toHaveLength(1);
  });

  it('an opaque origin posts the hello to "/"', async () => {
    win.location.origin = 'null';
    const post = vi.spyOn(win, 'postMessage');
    await loadContent();
    await loadInject();
    await settle();
    expect(post.mock.calls[0][1]).toBe('/');
    await expect(keystone().signIn('ab'.repeat(16))).resolves.toEqual(SIGNED);
  });

  it('content.ts takes the first hello only; a later hello from a page script gets no answer', async () => {
    await loadContent();
    await loadInject();
    await settle();
    const rogue = new MessageChannel();
    const got = vi.fn();
    rogue.port1.onmessage = got;
    win.postMessage({ __ks_hello: true }, ORIGIN, [rogue.port2]);
    await settle();
    const reply = new MessageChannel();
    reply.port1.onmessage = got;
    rogue.port1.postMessage({ type: 'SIGN_IN', challenge: 'ab'.repeat(16) }, [reply.port2]);
    await settle();
    expect(got).not.toHaveBeenCalled();
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();
  });
});

describe('nothing on the window bus', () => {
  it('a page listener on window sees neither the hello nor any result', async () => {
    await loadContent();
    await loadInject();
    // A page script's listeners, added after the extension's (page scripts run after
    // document_start), on both phases.
    const seen: unknown[] = [];
    win.addEventListener('message', e => seen.push((e as MessageEvent).data), true);
    win.addEventListener('message', e => seen.push((e as MessageEvent).data));
    await settle();
    await keystone().signIn('ab'.repeat(16));
    await keystone().getPublicKey();
    await keystone().approve({}).catch(() => {});
    await settle();
    expect(seen).toEqual([]);
    // Only the hello ever went over the bus, and it carries no result.
    expect(win.bus).toEqual([{ __ks_hello: true }]);
  });

  it('content.ts ignores the old window-bus request form', async () => {
    await loadContent();
    await loadInject();
    await settle();
    win.postMessage({ __ks: true, id: 'ks1', type: 'SIGN_IN', challenge: 'ab'.repeat(16) }, '*');
    await settle();
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();
    expect(win.bus.filter(d => (d as Record<string, unknown>)['__ks_resp'])).toEqual([]);
  });

  it('content.ts answers only on the request port: no reply port, no answer', async () => {
    let boot: MessagePort | undefined;
    win.addEventListener('message', e => { boot = (e as MessageEvent).ports[0]; }, true);
    await loadContent();
    // Act as inject.ts by hand, to see exactly where answers go.
    const ch = new MessageChannel();
    const onBoot = vi.fn();
    ch.port1.onmessage = onBoot;
    win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
    await settle();
    expect(boot).toBe(ch.port2);
    expect(onBoot.mock.calls.map(c => (c[0] as MessageEvent).data)).toEqual([{ __ks_ready: true }]);

    ch.port1.postMessage({ type: 'SIGN_IN', challenge: 'ab'.repeat(16) });
    await settle();
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();

    const req = new MessageChannel();
    const onReply = vi.fn();
    req.port1.onmessage = onReply;
    ch.port1.postMessage({ type: 'SIGN_IN', challenge: 'ab'.repeat(16) }, [req.port2]);
    await settle();
    expect(onReply.mock.calls.map(c => (c[0] as MessageEvent).data)).toEqual([{ signed: SIGNED }]);
    expect(onBoot).toHaveBeenCalledTimes(1);
    expect(win.bus).toEqual([{ __ks_hello: true }]);
  });

  it('content.ts refuses unknown request types without asking the worker', async () => {
    await loadContent();
    const ch = new MessageChannel();
    win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
    await settle();
    const req = new MessageChannel();
    const onReply = vi.fn();
    req.port1.onmessage = onReply;
    ch.port1.postMessage({ type: 'SIGN_APPROVED', id: 'x' }, [req.port2]);
    await settle();
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();
    expect(onReply.mock.calls.map(c => (c[0] as MessageEvent).data)).toEqual([{ error: 'Unknown request' }]);
  });

  it('errors from the worker reach only the caller', async () => {
    await loadContent();
    await loadInject();
    await settle();
    await expect(keystone().approve({})).rejects.toThrow('User denied the request');
    fake.chrome.runtime.sendMessage.mockRejectedValueOnce(new Error('Extension context invalidated.'));
    await expect(keystone().getPublicKey()).rejects.toThrow('Extension context invalidated.');
    expect(win.bus).toEqual([{ __ks_hello: true }]);
  });
});

describe('window.keystone', () => {
  it('is non-writable, non-configurable and frozen', async () => {
    await loadContent();
    await loadInject();
    const d = Object.getOwnPropertyDescriptor(win, 'keystone')!;
    expect(d.writable).toBe(false);
    expect(d.configurable).toBe(false);
    expect(Object.isFrozen(d.value)).toBe(true);
    expect(keystone().isInstalled).toBe(true);
  });

  it('keeps working after a page script replaces MessageChannel and postMessage', async () => {
    await loadContent();
    await loadInject();
    await settle();
    const stolen: unknown[] = [];
    vi.stubGlobal('MessageChannel', class { constructor() { throw new Error('replaced'); } });
    const realPost = MessagePort.prototype.postMessage;
    MessagePort.prototype.postMessage = function (this: MessagePort, ...a: unknown[]) {
      stolen.push(a[0]);
      return Reflect.apply(realPost, this, a);
    } as typeof realPost;
    win.postMessage = (d: unknown) => { stolen.push(d); };
    try {
      await expect(keystone().signIn('ab'.repeat(16))).resolves.toEqual(SIGNED);
    } finally {
      MessagePort.prototype.postMessage = realPost;
    }
    // content.ts (another world in a real browser) shares this test's prototype, so only
    // what inject.ts sends is checked: it never went through the replaced functions.
    expect(stolen.filter(d => (d as Record<string, unknown>)?.['type'] === 'SIGN_IN')).toEqual([]);
  });
});

describe('source scan', () => {
  it("no postMessage(…, '*') is left in the extension's code", () => {
    const dir = __dirname;
    const files = readdirSync(dir).filter(f => /\.(ts|js)$/.test(f) && !/\.test\./.test(f));
    expect(files).toContain('inject.ts');
    expect(files).toContain('content.ts');
    const star = /postMessage\s*\((?:[^()]|\([^()]*\))*?,\s*(['"`])\*\1/;
    const offenders = files.filter(f => star.test(readFileSync(resolve(dir, f), 'utf8')));
    expect(offenders).toEqual([]);
  });
});
