// A sign request from a page, from the worker's side. Chrome stops an idle worker after about
// 30 s while the approval window may stay open for two minutes, so nothing about a request may
// live only in the worker's memory: the worker answers the page at once with a request id,
// keeps the request in chrome.storage.session, and pushes the result to the page's own
// document when the person decides. Whatever goes wrong, nothing is signed.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { verifySignIn, type SignedMessage } from '../../wasm/js/keystone-core';
import { installFakeChrome, type PageSender } from './test/fake-chrome';

// Counts every signature the worker makes, and still makes it.
const spy = vi.hoisted(() => ({ signed: [] as unknown[][] }));
vi.mock('./crypto', async importOriginal => {
  const actual = await importOriginal<typeof import('./crypto')>();
  return {
    ...actual,
    signMessage: (...args: Parameters<typeof actual.signMessage>) => {
      spy.signed.push(args);
      return actual.signMessage(...args);
    },
  };
});

vi.setConfig({ testTimeout: 60_000 });

const fake = installFakeChrome();
const realSession = fake.chrome.storage.session;
const PASSWORD = 'correct horse battery';
const SEED_HEX = '11'.repeat(32);
const A = 'https://desk.example.com';
const B = 'https://other.example.com';
const PAGE: PageSender = { origin: A, tabId: 7, frameId: 0, documentId: 'DOC-A' };
const DENIED = { error: 'User denied the request' };

let clock = 1_800_000_000_000;
let pubkey = '';
let unlocked: unknown;
let challengeCount = 0;
const challenge = () => (++challengeCount).toString(16).padStart(64, '0');

// A worker start: the module runs from the top, with nothing in memory. What is in
// chrome.storage (the fake's Maps) is still there, as in Chrome.
async function startWorker() {
  vi.resetModules();
  await import('./background');
  await settle();
}
const settle = () => new Promise(r => setTimeout(r, 10));

beforeAll(async () => {
  await startWorker();
  const r = await fake.sendFromPopup({ type: 'SETUP_IMPORT', privkeyHex: SEED_HEX, password: PASSWORD });
  expect(r['ok']).toBe(true);
  pubkey = r['pubkeyHex'] as string;
  unlocked = fake.session.get('session');
});

beforeEach(async () => {
  fake.chrome.storage.session = realSession;
  vi.spyOn(Date, 'now').mockImplementation(() => clock);
  // Each test starts unlocked, with no request waiting and a fresh limiter.
  // (Unlocking with the password would run Argon2id before every test.)
  fake.session.clear();
  fake.session.set('session', { ...(unlocked as object), exp: clock + 1_800_000 });
  fake.chrome.windows.create.mockClear();
  fake.chrome.windows.remove.mockClear();
  fake.chrome.windows.update.mockClear();
  fake.chrome.tabs.sendMessage.mockReset();
  fake.chrome.tabs.sendMessage.mockResolvedValue(undefined);
  spy.signed.length = 0;
  await startWorker();
});

async function ask(from: PageSender = PAGE, c = challenge()) {
  const ack = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: c }, from);
  return { ack, requestId: ack['requestId'] as string, challenge: c };
}

const approve = (requestId: string, password?: string) =>
  fake.sendFromPopup({ type: 'SIGN_APPROVED', requestId, password });

function pushes() {
  return fake.chrome.tabs.sendMessage.mock.calls.map(([tabId, msg, options]) => ({ tabId, msg, options })) as {
    tabId: number;
    msg: { type: string; requestId: string; result: { signed?: SignedMessage; error?: string } };
    options: unknown;
  }[];
}

const windowOf = (requestId: string) =>
  (fake.session.get(`req_${requestId}`) as { windowId: number }).windowId;

describe('ack, then push', () => {
  it('answers the page at once with a request id, keeps the request in storage.session, and signs nothing', async () => {
    const { ack, requestId } = await ask();
    expect(ack).toEqual({ requestId: expect.stringMatching(/^[0-9a-f-]{36}$/) });
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(1);
    const url = (fake.chrome.windows.create.mock.calls[0][0] as { url: string }).url;
    expect(url).toBe(`chrome-extension://test-extension-id/approval.html?id=${requestId}`);
    expect(fake.session.get(`req_${requestId}`)).toEqual({
      pending: expect.objectContaining({ kind: 'sign-in', origin: A }),
      origin: A,
      tabId: 7,
      frameId: 0,
      documentId: 'DOC-A',
      windowId: expect.any(Number),
      expiresAt: clock + 120_000,
    });
    expect(spy.signed).toEqual([]);
    expect(fake.chrome.tabs.sendMessage).not.toHaveBeenCalled();
  });

  it('the approval window still gets the request, as before', async () => {
    const { requestId } = await ask();
    const p = await fake.sendFromPopup({ type: 'GET_PENDING', requestId });
    expect(p).toEqual(expect.objectContaining({ kind: 'sign-in', origin: A, unlocked: true }));
    expect(p).not.toHaveProperty('tabId');
    expect(p).not.toHaveProperty('documentId');
  });

  it('on Approve, pushes the signed result to the asking document only, once', async () => {
    const { requestId, challenge: c } = await ask();
    expect(await approve(requestId)).toEqual({});
    expect(pushes()).toEqual([
      {
        tabId: 7,
        msg: { type: 'KEYSTONE_RESULT', requestId, result: { signed: expect.any(Object) } },
        options: { frameId: 0, documentId: 'DOC-A' },
      },
    ]);
    expect(await verifySignIn(pushes()[0].msg.result.signed!, A, c)).toBe(pubkey);
    expect(spy.signed).toHaveLength(1);
    expect(fake.session.has(`req_${requestId}`)).toBe(false);
  });

  it('answers a frame in its own frame', async () => {
    const { requestId } = await ask({ origin: A, tabId: 9, frameId: 4, documentId: 'DOC-FRAME' });
    await approve(requestId);
    expect(pushes()[0].tabId).toBe(9);
    expect(pushes()[0].options).toEqual({ frameId: 4, documentId: 'DOC-FRAME' });
  });

  it('a second Approve of the same request signs nothing and pushes nothing', async () => {
    const { requestId } = await ask();
    await approve(requestId);
    expect(await approve(requestId)).toEqual({});
    expect(await approve(requestId, PASSWORD)).toEqual({});
    expect(spy.signed).toHaveLength(1);
    expect(pushes()).toHaveLength(1);
  });

  it('two Approves at the same moment sign once', async () => {
    const { requestId } = await ask();
    await Promise.all([approve(requestId), approve(requestId), approve(requestId)]);
    expect(spy.signed).toHaveLength(1);
    expect(pushes()).toHaveLength(1);
  });

  it('never keeps a signed result: nothing signed is in storage after the push', async () => {
    const { requestId } = await ask();
    await approve(requestId);
    const signature = pushes()[0].msg.result.signed!.signature;
    const stored = JSON.stringify([[...fake.session.entries()], [...fake.local.entries()]]);
    expect(stored).not.toContain(signature);
    expect(stored).not.toContain('"signed"');
  });

  it('a result the page is no longer there for is dropped, not kept', async () => {
    const { requestId } = await ask();
    fake.chrome.tabs.sendMessage.mockRejectedValue(new Error('Could not establish connection.'));
    expect(await approve(requestId)).toEqual({});
    expect(fake.session.has(`req_${requestId}`)).toBe(false);
    expect(JSON.stringify([...fake.session.entries()])).not.toContain('"signed"');
  });

  it('Deny pushes the refusal once, and a later Approve signs nothing', async () => {
    const { requestId } = await ask();
    await fake.sendFromPopup({ type: 'SIGN_DENIED', requestId });
    await settle();
    expect(pushes()).toEqual([
      { tabId: 7, msg: { type: 'KEYSTONE_RESULT', requestId, result: DENIED }, options: { frameId: 0, documentId: 'DOC-A' } },
    ]);
    await approve(requestId);
    await fake.sendFromPopup({ type: 'SIGN_DENIED', requestId });
    await settle();
    expect(spy.signed).toEqual([]);
    expect(pushes()).toHaveLength(1);
  });

  it('a wrong password keeps the request; the right one then signs', async () => {
    await fake.sendFromPopup({ type: 'LOCK' });
    const { requestId, challenge: c } = await ask();
    expect(await approve(requestId)).toEqual({ error: 'LOCKED' });
    expect(await approve(requestId, 'not the password')).toEqual({ error: 'WRONG_PASSWORD' });
    expect(spy.signed).toEqual([]);
    expect(pushes()).toEqual([]);
    expect(await approve(requestId, PASSWORD)).toEqual({});
    expect(await verifySignIn(pushes()[0].msg.result.signed!, A, c)).toBe(pubkey);
  });

  it('a request that names no tab, frame or document is refused: there would be nowhere to answer', async () => {
    for (const from of [
      { origin: A, frameId: 0, documentId: 'D' },
      { origin: A, tabId: 7, documentId: 'D' },
      { origin: A, tabId: 7, frameId: 0 },
      { origin: A, tabId: 7, frameId: 0, documentId: '' },
    ]) {
      const { ack } = await ask(from);
      expect(ack).toEqual({ error: expect.any(String) });
    }
    expect(fake.chrome.windows.create).not.toHaveBeenCalled();
    expect([...fake.session.keys()].filter(k => k.startsWith('req_'))).toEqual([]);
  });

  it('if the window cannot be opened the request is refused and forgotten', async () => {
    fake.chrome.windows.create.mockRejectedValueOnce(new Error('no window'));
    const { ack } = await ask();
    expect(ack).toEqual({ error: expect.any(String) });
    expect([...fake.session.keys()].filter(k => k.startsWith('req_'))).toEqual([]);
    // The site is not left blocked by a window that never opened.
    expect((await ask()).ack).toHaveProperty('requestId');
  });
});

describe('the worker is stopped while the window is open', () => {
  it('Approve after a restart still signs and pushes to the same document', async () => {
    const { requestId, challenge: c } = await ask();
    await startWorker();
    expect(await approve(requestId)).toEqual({});
    expect(pushes()).toHaveLength(1);
    expect(pushes()[0].tabId).toBe(7);
    expect(pushes()[0].options).toEqual({ frameId: 0, documentId: 'DOC-A' });
    expect(pushes()[0].msg.requestId).toBe(requestId);
    expect(await verifySignIn(pushes()[0].msg.result.signed!, A, c)).toBe(pubkey);
    expect(spy.signed).toHaveLength(1);
  });

  it('Deny after a restart still reaches the page', async () => {
    const { requestId } = await ask();
    await startWorker();
    await fake.sendFromPopup({ type: 'SIGN_DENIED', requestId });
    await settle();
    expect(pushes().map(p => p.msg.result)).toEqual([DENIED]);
    expect(spy.signed).toEqual([]);
  });

  it('a restart between two Approves does not sign twice', async () => {
    const { requestId } = await ask();
    await approve(requestId);
    await startWorker();
    await approve(requestId);
    expect(spy.signed).toHaveLength(1);
    expect(pushes()).toHaveLength(1);
  });
});

describe('missing or expired means nothing is signed', () => {
  it('Approve of a request that does not exist signs nothing', async () => {
    expect(await approve('00000000-0000-4000-8000-000000000000')).toEqual({});
    expect(await approve('00000000-0000-4000-8000-000000000000', PASSWORD)).toEqual({});
    expect(spy.signed).toEqual([]);
    expect(pushes()).toEqual([]);
  });

  it('Approve after 120 s signs nothing, and the window is told there is nothing to show', async () => {
    const { requestId } = await ask();
    clock += 120_000;
    expect(await fake.sendFromPopup({ type: 'GET_PENDING', requestId })).toBeNull();
    expect(await approve(requestId)).toEqual({});
    expect(await approve(requestId, PASSWORD)).toEqual({});
    expect(spy.signed).toEqual([]);
    expect(pushes().filter(p => p.msg.result.signed)).toEqual([]);
  });

  it('one millisecond before that it still signs', async () => {
    const { requestId } = await ask();
    clock += 119_999;
    await approve(requestId);
    expect(spy.signed).toHaveLength(1);
  });

  it('a record in the shape an older build stored (no tab, no expiry) signs nothing', async () => {
    const { requestId } = await ask();
    const rec = fake.session.get(`req_${requestId}`) as { pending: unknown };
    fake.session.set(`req_${requestId}`, rec.pending);
    expect(await fake.sendFromPopup({ type: 'GET_PENDING', requestId })).toBeNull();
    await approve(requestId);
    expect(spy.signed).toEqual([]);
  });

  it('a worker start sweeps expired requests and closes their windows', async () => {
    const { requestId } = await ask();
    const { requestId: live } = await ask({ ...PAGE, origin: B, documentId: 'DOC-B' });
    const windowId = windowOf(requestId);
    const rec = fake.session.get(`req_${live}`) as { expiresAt: number };
    fake.session.set(`req_${live}`, { ...rec, expiresAt: clock + 240_000 - 1 });
    clock += 120_000;
    await startWorker();
    expect(fake.session.has(`req_${requestId}`)).toBe(false);
    expect(fake.chrome.windows.remove).toHaveBeenCalledWith(windowId);
    // The other request has time left: kept, window untouched.
    expect(fake.session.has(`req_${live}`)).toBe(true);
    expect(fake.chrome.windows.remove).toHaveBeenCalledTimes(1);
    expect(spy.signed).toEqual([]);
    expect(pushes().filter(p => p.msg.result.signed)).toEqual([]);
  });

  it('an expired request does not hold its site’s one window', async () => {
    await ask();
    clock += 120_000;
    expect((await ask()).ack).toHaveProperty('requestId');
  });
});

describe('closing the window is Deny', () => {
  it('pushes the refusal, forgets the request, and a late Approve signs nothing', async () => {
    const { requestId } = await ask();
    fake.closeWindow(windowOf(requestId));
    await settle();
    expect(pushes()).toEqual([
      { tabId: 7, msg: { type: 'KEYSTONE_RESULT', requestId, result: DENIED }, options: { frameId: 0, documentId: 'DOC-A' } },
    ]);
    expect(fake.session.has(`req_${requestId}`)).toBe(false);
    await approve(requestId);
    expect(spy.signed).toEqual([]);
  });

  it('also when the worker was restarted in between', async () => {
    const { requestId } = await ask();
    const windowId = windowOf(requestId);
    await startWorker();
    fake.closeWindow(windowId);
    await settle();
    expect(pushes().map(p => p.msg.result)).toEqual([DENIED]);
  });

  it('the window closing itself after Approve pushes nothing more', async () => {
    const { requestId } = await ask();
    const windowId = windowOf(requestId);
    await approve(requestId);
    fake.closeWindow(windowId);
    await settle();
    expect(pushes()).toHaveLength(1);
    expect(pushes()[0].msg.result.signed).toBeTruthy();
  });

  it('some other window closing changes nothing', async () => {
    const { requestId } = await ask();
    fake.closeWindow(99_999);
    await settle();
    expect(pushes()).toEqual([]);
    expect(fake.session.has(`req_${requestId}`)).toBe(true);
  });
});

describe('storage.session unavailable', () => {
  const broken = () => {
    const fail = async () => {
      throw new Error('storage.session is not available');
    };
    fake.chrome.storage.session = { get: fail, set: fail, remove: fail } as typeof realSession;
  };

  it('the request is refused: no window, nothing signed', async () => {
    broken();
    const { ack } = await ask();
    expect(ack).toEqual({ error: expect.stringMatching(/nothing was signed/i) });
    expect(fake.chrome.windows.create).not.toHaveBeenCalled();
    expect(spy.signed).toEqual([]);
  });

  it('also when the area does not exist', async () => {
    fake.chrome.storage.session = undefined as unknown as typeof realSession;
    const { ack } = await ask();
    expect(ack).toEqual({ error: expect.stringMatching(/nothing was signed/i) });
    expect(fake.chrome.windows.create).not.toHaveBeenCalled();
  });

  it('a request accepted before the store failed is not signed', async () => {
    const { requestId } = await ask();
    broken();
    expect(await fake.sendFromPopup({ type: 'GET_PENDING', requestId })).toBeNull();
    expect(await approve(requestId, PASSWORD)).toEqual({});
    expect(spy.signed).toEqual([]);
    expect(pushes()).toEqual([]);
  });
});

describe('limits on how often a site may ask', () => {
  it('one open window per site: the second request is refused and the first window is left alone', async () => {
    const first = await ask();
    const second = await ask();
    expect(second.ack).toEqual({ error: expect.stringMatching(/already waiting/) });
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(1);
    expect(fake.chrome.windows.update).not.toHaveBeenCalled();
    expect(fake.chrome.windows.remove).not.toHaveBeenCalled();
    // The first request is untouched and still signs.
    await approve(first.requestId);
    expect(spy.signed).toHaveLength(1);
  });

  it('two requests at the same moment open one window', async () => {
    const [a, b] = await Promise.all([ask(), ask()]);
    expect([a.ack, b.ack].filter(x => 'requestId' in x)).toHaveLength(1);
    expect([a.ack, b.ack].filter(x => 'error' in x)).toHaveLength(1);
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(1);
  });

  it('three requests, then the fourth is refused until 20 s have passed', async () => {
    for (let i = 0; i < 3; i++) await approve((await ask()).requestId);
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/too many/i) });
    clock += 19_999;
    expect((await ask()).ack).toHaveProperty('error');
    clock += 1;
    expect((await ask()).ack).toHaveProperty('requestId');
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(4);
  });

  it('the budget survives a worker restart', async () => {
    for (let i = 0; i < 3; i++) await approve((await ask()).requestId);
    await startWorker();
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/too many/i) });
  });

  it('Deny empties the site’s budget', async () => {
    const { requestId } = await ask();
    await fake.sendFromPopup({ type: 'SIGN_DENIED', requestId });
    await settle();
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/too many/i) });
    // Another site is not punished for it.
    expect((await ask({ ...PAGE, origin: B })).ack).toHaveProperty('requestId');
    clock += 20_000;
    expect((await ask()).ack).toHaveProperty('requestId');
  });

  it('closing the window empties it too', async () => {
    const { requestId } = await ask();
    fake.closeWindow(windowOf(requestId));
    await settle();
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/too many/i) });
  });

  it('three windows in all: a fourth site is refused', async () => {
    const sites = ['https://a.example.com', 'https://b.example.com', 'https://c.example.com'];
    for (const origin of sites) expect((await ask({ ...PAGE, origin })).ack).toHaveProperty('requestId');
    expect((await ask({ ...PAGE, origin: B })).ack).toEqual({ error: expect.stringMatching(/too many/i) });
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(3);
  });

  it('the limits hold for every kind of request: sign-in, approval, and the blocked notice', async () => {
    const { signMessage } = await import('./crypto');
    const service = new Uint8Array(32).fill(0x21);
    const serviceRequest = (seed = service) => {
      const now = Math.floor(clock / 1000);
      return signMessage(seed, 'request', JSON.stringify({
        kind: 'keystone.request', v: 1, service: 'Front desk', origin: A, purpose: 'link',
        nonce: challenge().slice(0, 32), issued_at: now - 5, expires_at: now + 110,
      }));
    };
    const askApproval = (seed?: typeof service) =>
      fake.sendFromPage({ type: 'APPROVE_REQUEST', request: serviceRequest(seed) }, PAGE);
    spy.signed.length = 0;

    // While a sign-in waits, an approval request from the same site is refused.
    const signIn = await ask();
    expect(await askApproval()).toEqual({ error: expect.stringMatching(/already waiting/) });
    await approve(signIn.requestId);

    // An approval takes from the same budget, and pins the site's key.
    const approval = await askApproval();
    expect(fake.session.get(`req_${approval['requestId']}`)).toMatchObject({ pending: { kind: 'approve' } });
    await approve(approval['requestId'] as string);
    expect(fake.local.has('pins')).toBe(true);

    // A request signed by another key would show the blocked notice: it too takes one...
    const blocked = await askApproval(new Uint8Array(32).fill(0x22));
    expect(fake.session.get(`req_${blocked['requestId']}`)).toMatchObject({ pending: { kind: 'blocked' } });
    // ...and while it is open, nothing else from the site opens a window.
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/already waiting/) });
    await fake.sendFromPopup({ type: 'FORGET_PIN', requestId: blocked['requestId'] });
    // That was the third; the budget is spent for every kind.
    expect(await askApproval()).toEqual({ error: expect.stringMatching(/too many/i) });
    expect((await ask()).ack).toEqual({ error: expect.stringMatching(/too many/i) });
    expect(fake.chrome.windows.create).toHaveBeenCalledTimes(3);
    fake.local.delete('pins');
  });

  it('a request that fails its checks opens no window and costs nothing', async () => {
    for (let i = 0; i < 5; i++) {
      const r = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: 'I agree to pay' }, PAGE);
      expect(r).toEqual({ error: 'Keystone signs sign-in challenges only' });
    }
    expect(fake.chrome.windows.create).not.toHaveBeenCalled();
    for (let i = 0; i < 3; i++) await approve((await ask()).requestId);
  });
});
