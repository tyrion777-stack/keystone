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
  isInstalled: true | undefined;
  version: string | undefined;
  connect(): Promise<string>;
  getPublicKey(): Promise<string | null>;
  signIn(challenge: string): Promise<unknown>;
  approve(request: unknown): Promise<unknown>;
};

const fake = installFakeChrome();
let win: FakeWindow;
const opened: MessagePort[] = [];
const settle = () => new Promise(r => setTimeout(r, 20));
const keystone = () => (win as unknown as { keystone: Keystone }).keystone;

// The worker's side of a sign request: it answers at once with a request id, and pushes the
// result to this document later, when the person has decided (here: a moment later).
let requests = 0;
const push = (requestId: string, result: unknown, senderId?: string) =>
  fake.sendFromWorker({ type: 'KEYSTONE_RESULT', requestId, result }, senderId);
function decideSoon(result: unknown) {
  const requestId = `request-${++requests}`;
  setTimeout(() => push(requestId, result), 5);
  return { requestId };
}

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
      case 'SIGN_IN_REQUEST': return decideSoon({ signed: SIGNED });
      case 'APPROVE_REQUEST': return decideSoon({ error: 'User denied the request' });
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
    // inject.ts asked for this site's status at the handshake; nothing may follow from the rogue.
    fake.chrome.runtime.sendMessage.mockClear();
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
    fake.chrome.runtime.sendMessage.mockClear();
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

  it('content.ts passes on no request to list or disconnect sites', async () => {
    await loadContent();
    const ch = new MessageChannel();
    win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
    await settle();
    const got: unknown[] = [];
    for (const type of ['LIST_CONNECTIONS', 'REVOKE_CONNECTION']) {
      const req = new MessageChannel();
      req.port1.onmessage = e => got.push(e.data);
      ch.port1.postMessage({ type, origin: ORIGIN }, [req.port2]);
    }
    await settle();
    expect(fake.chrome.runtime.sendMessage).not.toHaveBeenCalled();
    expect(got).toEqual([{ error: 'Unknown request' }, { error: 'Unknown request' }]);
  });

  it('errors from the worker reach only the caller', async () => {
    await loadContent();
    await loadInject();
    await settle();
    await expect(keystone().approve({})).rejects.toThrow('User denied the request');
    // After a refusal inject.ts asks for the site's status again; let that pass first.
    await settle();
    fake.chrome.runtime.sendMessage.mockRejectedValueOnce(new Error('Extension context invalidated.'));
    await expect(keystone().getPublicKey()).rejects.toThrow('Extension context invalidated.');
    expect(win.bus).toEqual([{ __ks_hello: true }]);
  });
});

describe('the result is pushed later, when the person has decided', () => {
  // Acts as inject.ts by hand: one request, and everything that arrives on its reply port.
  async function request(msg: Record<string, unknown>) {
    await loadContent();
    const ch = new MessageChannel();
    win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
    await settle();
    const req = new MessageChannel();
    const got: unknown[] = [];
    req.port1.onmessage = e => got.push(e.data);
    ch.port1.postMessage(msg, [req.port2]);
    await settle();
    return got;
  }
  const SIGN_IN = { type: 'SIGN_IN', challenge: 'ab'.repeat(16) };

  beforeEach(() => {
    fake.chrome.runtime.sendMessage.mockImplementation(async () => ({ requestId: 'r-1' }));
  });

  it('the worker’s request id is not an answer: the reply port stays open and silent', async () => {
    const got = await request(SIGN_IN);
    expect(got).toEqual([]);
    push('r-1', { signed: SIGNED });
    await settle();
    expect(got).toEqual([{ signed: SIGNED }]);
  });

  it('delivers one result per request: a second push is dropped', async () => {
    const got = await request(SIGN_IN);
    push('r-1', { error: 'User denied the request' });
    push('r-1', { signed: SIGNED });
    await settle();
    expect(got).toEqual([{ error: 'User denied the request' }]);
  });

  it('ignores a push for a request this document did not make', async () => {
    const got = await request(SIGN_IN);
    push('r-2', { signed: SIGNED });
    await settle();
    expect(got).toEqual([]);
  });

  it('ignores a push that does not come from this extension', async () => {
    const got = await request(SIGN_IN);
    push('r-1', { signed: SIGNED }, 'some-other-extension');
    await settle();
    expect(got).toEqual([]);
    push('r-1', { signed: SIGNED });
    await settle();
    expect(got).toEqual([{ signed: SIGNED }]);
  });

  it('passes on the signed message or the error, and nothing else', async () => {
    const got = await request(SIGN_IN);
    push('r-1', { signed: SIGNED, requestId: 'r-1', tabId: 7, extra: 'x' });
    await settle();
    expect(got).toEqual([{ signed: SIGNED }]);
  });

  it('a push with no result in it is an error for the page, not a hang', async () => {
    const got = await request(SIGN_IN);
    push('r-1', null);
    await settle();
    expect(got).toEqual([{ error: 'Signing failed' }]);
  });

  it('a refusal from the worker is answered at once', async () => {
    fake.chrome.runtime.sendMessage.mockImplementation(async () => ({ error: 'Too many requests' }));
    expect(await request(SIGN_IN)).toEqual([{ error: 'Too many requests' }]);
  });

  it('an answer that is neither a request id nor an error is a failure, never a result', async () => {
    fake.chrome.runtime.sendMessage.mockImplementation(async () => ({ signed: SIGNED }));
    expect(await request(SIGN_IN)).toEqual([{ error: 'Signing failed' }]);
  });

  it('no answer at all from the worker is a failure too', async () => {
    fake.chrome.runtime.sendMessage.mockImplementation(async () => undefined);
    expect(await request(SIGN_IN)).toEqual([{ error: 'Signing failed' }]);
  });

  it('gives up after 120 s, and a push after that goes nowhere', async () => {
    const got = await request(SIGN_IN);
    const turn = () => new Promise(r => setImmediate(r));
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      // The timer was set before the clock was faked, so this test restarts the request.
      const ch = new MessageChannel();
      const req = new MessageChannel();
      const late: unknown[] = [];
      req.port1.onmessage = e => late.push(e.data);
      fake.chrome.runtime.sendMessage.mockImplementation(async () => ({ requestId: 'r-9' }));
      // A second hello is not taken (content.ts takes one), so load a fresh copy.
      vi.resetModules();
      win = new FakeWindow();
      (globalThis as unknown as { window: unknown }).window = win;
      await loadContent();
      win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
      await vi.advanceTimersByTimeAsync(1);
      await turn();
      ch.port1.postMessage(SIGN_IN, [req.port2]);
      for (let i = 0; i < 5; i++) await turn();
      await vi.advanceTimersByTimeAsync(119_990);
      for (let i = 0; i < 5; i++) await turn();
      expect(late).toEqual([]);
      await vi.advanceTimersByTimeAsync(20);
      for (let i = 0; i < 5; i++) await turn();
      expect(late).toEqual([{ error: 'Keystone: request timed out' }]);
      push('r-9', { signed: SIGNED });
      for (let i = 0; i < 5; i++) await turn();
      expect(late).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
    expect(got).toEqual([]);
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

describe('a site learns that Keystone is installed, and its version, only once connected', () => {
  // The worker's answers for this document's site.
  function worker(over: Record<string, (msg: Record<string, unknown>) => unknown>) {
    fake.chrome.runtime.sendMessage.mockImplementation(async (msg: Record<string, unknown>) => {
      const answer = over[msg['type'] as string];
      return answer ? answer(msg) : {};
    });
  }
  async function load() {
    await loadContent();
    await loadInject();
    await settle();
  }

  it('not connected: isInstalled and version are undefined', async () => {
    worker({ GET_STATUS: () => ({ connected: false }) });
    await load();
    expect(keystone().isInstalled).toBeUndefined();
    expect(keystone().version).toBeUndefined();
    expect(JSON.stringify(keystone())).not.toMatch(/\d+\.\d+\.\d+/);
    expect(fake.chrome.runtime.sendMessage).toHaveBeenCalledWith({ type: 'GET_STATUS' });
  });

  it('before the content script has answered at all: undefined', async () => {
    worker({ GET_STATUS: () => ({ connected: true }) });
    await loadInject();
    expect(keystone().isInstalled).toBeUndefined();
    expect(keystone().version).toBeUndefined();
    await settle();
    expect(keystone().isInstalled).toBeUndefined();
  });

  it('connected: isInstalled is true and version is a version', async () => {
    worker({ GET_STATUS: () => ({ connected: true }) });
    await load();
    expect(keystone().isInstalled).toBe(true);
    expect(keystone().version).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('only connected:true counts', async () => {
    for (const answer of [undefined, null, {}, { connected: 'true' }, { connected: 1 }, { error: 'x' }, 'true']) {
      vi.resetModules();
      win = new FakeWindow();
      (globalThis as unknown as { window: unknown }).window = win;
      worker({ GET_STATUS: () => answer });
      await load();
      expect(keystone().isInstalled, JSON.stringify(answer)).toBeUndefined();
      expect(keystone().version, JSON.stringify(answer)).toBeUndefined();
    }
  });

  it('the content script passes on connected and nothing else', async () => {
    worker({ GET_STATUS: () => ({ connected: true, pubkey: 'dd'.repeat(32), since: 5 }) });
    await loadContent();
    const ch = new MessageChannel();
    win.postMessage({ __ks_hello: true }, ORIGIN, [ch.port2]);
    await settle();
    const req = new MessageChannel();
    const got: unknown[] = [];
    req.port1.onmessage = e => got.push(e.data);
    ch.port1.postMessage({ type: 'GET_STATUS' }, [req.port2]);
    await settle();
    expect(got).toEqual([{ connected: true }]);
  });

  it('connect() asks for the key; once the person approves, the site is connected', async () => {
    worker({
      GET_STATUS: () => ({ connected: false }),
      GET_PUBKEY: () => decideSoon({ pubkey: 'dd'.repeat(32) }),
    });
    await load();
    expect(keystone().isInstalled).toBeUndefined();
    await expect(keystone().connect()).resolves.toBe('dd'.repeat(32));
    expect(keystone().isInstalled).toBe(true);
    expect(keystone().version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(win.bus).toEqual([{ __ks_hello: true }]);
  });

  it('connect() denied: the call rejects and nothing is revealed', async () => {
    worker({
      GET_STATUS: () => ({ connected: false }),
      GET_PUBKEY: () => decideSoon({ error: 'User denied the request' }),
    });
    await load();
    await expect(keystone().connect()).rejects.toThrow('User denied the request');
    await expect(keystone().getPublicKey()).rejects.toThrow('User denied the request');
    await settle();
    expect(keystone().isInstalled).toBeUndefined();
    expect(keystone().version).toBeUndefined();
  });

  it('getPublicKey() on a connected site answers at once', async () => {
    worker({ GET_STATUS: () => ({ connected: true }), GET_PUBKEY: () => ({ pubkey: 'dd'.repeat(32) }) });
    await load();
    await expect(keystone().getPublicKey()).resolves.toBe('dd'.repeat(32));
    await expect(keystone().connect()).resolves.toBe('dd'.repeat(32));
  });

  it('a sign-in the person approved connects the site too', async () => {
    worker({ GET_STATUS: () => ({ connected: false }), SIGN_IN_REQUEST: () => decideSoon({ signed: SIGNED }) });
    await load();
    await keystone().signIn('ab'.repeat(16));
    expect(keystone().isInstalled).toBe(true);
  });

  it('a site the person disconnected finds out at its next refused call', async () => {
    let connected = true;
    worker({
      GET_STATUS: () => ({ connected }),
      GET_PUBKEY: () => (connected ? { pubkey: 'dd'.repeat(32) } : decideSoon({ error: 'User denied the request' })),
    });
    await load();
    expect(keystone().isInstalled).toBe(true);
    connected = false;
    await expect(keystone().getPublicKey()).rejects.toThrow('User denied the request');
    await settle();
    expect(keystone().isInstalled).toBeUndefined();
  });

  it('a key is never taken from a pushed signature, nor a signature from a pushed key', async () => {
    worker({
      GET_PUBKEY: () => decideSoon({ signed: SIGNED }),
      SIGN_IN_REQUEST: () => decideSoon({ pubkey: 'dd'.repeat(32) }),
    });
    await load();
    await expect(keystone().connect()).rejects.toThrow();
    await expect(keystone().signIn('ab'.repeat(16))).rejects.toThrow('Signing failed');
    expect(keystone().isInstalled).toBeUndefined();
  });

  it('a key that is not a string is an error, not a key', async () => {
    worker({ GET_PUBKEY: () => ({ pubkey: { toString: () => 'x' } }) });
    await load();
    await expect(keystone().connect()).rejects.toThrow();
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
