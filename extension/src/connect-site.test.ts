// A site learns the person's public key only once the person has connected it. The key is the
// same on every site, so handing it to any page that asks would let sites recognise the person
// across the web without their knowing. An unconnected site that asks gets an approval window
// instead (the same store, limits and gate as a sign request, and no password: nothing is
// signed). Approving a sign-in or a request connects the site too, since the signature carries
// the key anyway. The person disconnects a site from the popup; no page can.
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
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
const PASSWORD = 'correct horse battery';
const SEED_HEX = '11'.repeat(32);
const SERVICE_SEED = new Uint8Array(32).fill(0x22);
const A = 'https://desk.example.com';
const B = 'https://other.example.com';
const PAGE: PageSender = { origin: A, tabId: 7, frameId: 0, documentId: 'DOC-A' };
const PAGE_B: PageSender = { origin: B, tabId: 8, frameId: 0, documentId: 'DOC-B' };
const DENIED = { error: 'User denied the request' };

let clock = 1_800_000_000_000;
let pubkey = '';
let unlocked: unknown;
let challengeCount = 0;
const challenge = () => (++challengeCount).toString(16).padStart(64, '0');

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
  vi.spyOn(Date, 'now').mockImplementation(() => clock);
  // Each test starts unlocked, with no site connected, no request waiting and a fresh limiter.
  fake.session.clear();
  fake.session.set('session', { ...(unlocked as object), exp: clock + 1_800_000 });
  fake.local.delete('connections');
  fake.local.delete('pins');
  fake.local.set('pubkeyHex', pubkey);
  fake.chrome.windows.create.mockClear();
  fake.chrome.tabs.sendMessage.mockReset();
  fake.chrome.tabs.sendMessage.mockResolvedValue(undefined);
  spy.signed.length = 0;
  await startWorker();
});

const getKey = (from: PageSender = PAGE) => fake.sendFromPage({ type: 'GET_PUBKEY' }, from);
const approve = (requestId: string, password?: string) =>
  fake.sendFromPopup({ type: 'SIGN_APPROVED', requestId, password });
const deny = async (requestId: string) => {
  await fake.sendFromPopup({ type: 'SIGN_DENIED', requestId });
  await settle();
};
const connections = () => fake.local.get('connections') as Record<string, { since: number }> | undefined;
const windows = () => fake.chrome.windows.create.mock.calls.length;

function pushes() {
  return fake.chrome.tabs.sendMessage.mock.calls.map(([tabId, msg, options]) => ({ tabId, msg, options })) as {
    tabId: number;
    msg: { type: string; requestId: string; result: Record<string, unknown> };
    options: unknown;
  }[];
}

/** Connects `from`'s site as the person would: the site asks, the person approves. */
async function connect(from: PageSender = PAGE) {
  const ack = await getKey(from);
  await approve(ack['requestId'] as string);
  fake.chrome.windows.create.mockClear();
  fake.chrome.tabs.sendMessage.mockClear();
  fake.session.delete('rate_limit');
}

async function serviceRequest(origin: string, over: Record<string, unknown> = {}) {
  const { signMessage } = await vi.importActual<typeof import('./crypto')>('./crypto');
  const now = Math.floor(clock / 1000);
  return signMessage(SERVICE_SEED, 'request', JSON.stringify({
    kind: 'keystone.request', v: 1, service: 'Front desk', origin, purpose: 'link',
    nonce: 'ab'.repeat(16), issued_at: now - 5, expires_at: now + 120, ...over,
  }));
}

describe('a site that is not connected', () => {
  it('asking for the key opens a connect window and gives the page no key', async () => {
    const ack = await getKey();
    expect(ack).toEqual({ requestId: expect.stringMatching(/^[0-9a-f-]{36}$/) });
    expect(JSON.stringify(ack)).not.toContain(pubkey);
    expect(windows()).toBe(1);
    const url = (fake.chrome.windows.create.mock.calls[0][0] as { url: string }).url;
    expect(url).toBe(`chrome-extension://test-extension-id/approval.html?id=${ack['requestId']}`);
    expect(fake.session.get(`req_${ack['requestId']}`)).toEqual(
      expect.objectContaining({ pending: { kind: 'connect', origin: A }, origin: A, tabId: 7, documentId: 'DOC-A' }),
    );
    expect(pushes()).toEqual([]);
    expect(connections()).toBeUndefined();
  });

  it('the window is told it is a connect request, for this site', async () => {
    const ack = await getKey();
    const p = await fake.sendFromPopup({ type: 'GET_PENDING', requestId: ack['requestId'] });
    expect(p).toEqual({ kind: 'connect', origin: A, unlocked: true });
  });

  it('the key reaches the page only after Approve, by push to the asking document', async () => {
    const ack = await getKey();
    const requestId = ack['requestId'] as string;
    expect(JSON.stringify(pushes())).not.toContain(pubkey);
    expect(await approve(requestId)).toEqual({});
    expect(pushes()).toEqual([
      {
        tabId: 7,
        msg: { type: 'KEYSTONE_RESULT', requestId, result: { pubkey } },
        options: { frameId: 0, documentId: 'DOC-A' },
      },
    ]);
    expect(connections()).toEqual({ [A]: { since: Math.floor(clock / 1000) } });
    expect(spy.signed).toEqual([]);
  });

  it('connecting needs no password, even when Keystone is locked', async () => {
    await fake.sendFromPopup({ type: 'LOCK' });
    const ack = await getKey();
    expect(await fake.sendFromPopup({ type: 'GET_PENDING', requestId: ack['requestId'] })).toEqual({
      kind: 'connect', origin: A, unlocked: false,
    });
    expect(await approve(ack['requestId'] as string)).toEqual({});
    expect(pushes()[0].msg.result).toEqual({ pubkey });
    // Connecting unlocks nothing.
    expect(fake.session.has('session')).toBe(false);
  });

  it('Deny gives the page a refusal and no key, and the site stays unconnected', async () => {
    const ack = await getKey();
    await deny(ack['requestId'] as string);
    expect(pushes().map(p => p.msg.result)).toEqual([DENIED]);
    expect(connections()).toBeUndefined();
    await approve(ack['requestId'] as string);
    expect(pushes()).toHaveLength(1);
    expect(connections()).toBeUndefined();
  });

  it('closing the window is Deny', async () => {
    const ack = await getKey();
    const { windowId } = fake.session.get(`req_${ack['requestId']}`) as { windowId: number };
    fake.closeWindow(windowId);
    await settle();
    expect(pushes().map(p => p.msg.result)).toEqual([DENIED]);
    expect(connections()).toBeUndefined();
  });

  it('a second Approve of the same connect request pushes nothing more', async () => {
    const ack = await getKey();
    await Promise.all([approve(ack['requestId'] as string), approve(ack['requestId'] as string)]);
    await approve(ack['requestId'] as string);
    expect(pushes()).toHaveLength(1);
  });

  it('a request that names no tab, frame or document gets no key and no window', async () => {
    const r = await fake.sendFromPage({ type: 'GET_PUBKEY' }, { origin: A });
    expect(r).toEqual({ error: expect.any(String) });
    expect(windows()).toBe(0);
  });

  it('with no key set up, approving connects nothing and gives an error', async () => {
    fake.local.delete('pubkeyHex');
    const ack = await getKey();
    await approve(ack['requestId'] as string);
    expect(pushes().map(p => p.msg.result)).toEqual([{ error: 'No key configured' }]);
    expect(connections()).toBeUndefined();
  });
});

describe('connect requests obey the same limits as sign requests', () => {
  it('one window per site: a second ask while the first waits is refused', async () => {
    await getKey();
    const second = await getKey();
    expect(second).toEqual({ error: 'Keystone: a request from this site is already waiting for you' });
    const signIn = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: challenge() }, PAGE);
    expect(signIn).toEqual({ error: 'Keystone: a request from this site is already waiting for you' });
    expect(windows()).toBe(1);
  });

  it('after a Deny the site cannot ask again for a while', async () => {
    const ack = await getKey();
    await deny(ack['requestId'] as string);
    expect(await getKey()).toEqual({ error: 'Keystone: too many requests from this site; try again in a moment' });
    expect(windows()).toBe(1);
    clock += 20_000;
    expect(await getKey()).toEqual({ requestId: expect.any(String) });
  });

  it('a connect request runs out like any other', async () => {
    const ack = await getKey();
    clock += 120_001;
    expect(await approve(ack['requestId'] as string)).toEqual({});
    expect(JSON.stringify(pushes())).not.toContain(pubkey);
    expect(connections()).toBeUndefined();
  });
});

describe('a connected site', () => {
  it('gets the key at once, with no window', async () => {
    await connect();
    expect(await getKey()).toEqual({ pubkey });
    expect(windows()).toBe(0);
  });

  it('is connected for its own origin only', async () => {
    await connect();
    expect(await getKey(PAGE_B)).toEqual({ requestId: expect.any(String) });
    expect(await getKey({ ...PAGE, origin: 'http://desk.example.com' })).toEqual({ requestId: expect.any(String) });
  });

  it('stays connected across a worker restart, and keeps its first date', async () => {
    await connect();
    const since = connections()![A].since;
    clock += 86_400_000;
    await startWorker();
    expect(await getKey()).toEqual({ pubkey });
    const ack = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: challenge() }, PAGE);
    await approve(ack['requestId'] as string);
    expect(connections()![A].since).toBe(since);
  });

  it('a stored connection that is not well formed does not count', async () => {
    for (const bad of [{ [A]: true }, { [A]: { since: 'yesterday' } }, [A], 'yes', { [A]: null }]) {
      fake.local.set('connections', bad);
      fake.session.clear();
      expect(await getKey(), JSON.stringify(bad)).toEqual({ requestId: expect.any(String) });
    }
  });
});

describe('approving a signature connects the site', () => {
  it('a sign-in', async () => {
    const ack = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: challenge() }, PAGE);
    expect(connections()).toBeUndefined();
    await approve(ack['requestId'] as string);
    expect(spy.signed).toHaveLength(1);
    expect(connections()).toEqual({ [A]: { since: Math.floor(clock / 1000) } });
    fake.chrome.windows.create.mockClear();
    expect(await getKey()).toEqual({ pubkey });
    expect(windows()).toBe(0);
  });

  it('a request', async () => {
    const ack = await fake.sendFromPage({ type: 'APPROVE_REQUEST', request: await serviceRequest(A) }, PAGE);
    await approve(ack['requestId'] as string);
    expect(spy.signed).toHaveLength(1);
    expect(connections()).toEqual({ [A]: { since: Math.floor(clock / 1000) } });
  });

  it('a denied sign-in does not', async () => {
    const ack = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: challenge() }, PAGE);
    await deny(ack['requestId'] as string);
    expect(connections()).toBeUndefined();
  });

  it('a sign-in that could not be signed does not', async () => {
    await fake.sendFromPopup({ type: 'LOCK' });
    const ack = await fake.sendFromPage({ type: 'SIGN_IN_REQUEST', challenge: challenge() }, PAGE);
    expect(await approve(ack['requestId'] as string)).toEqual({ error: 'LOCKED' });
    expect(await approve(ack['requestId'] as string, 'not the password')).toEqual({ error: 'WRONG_PASSWORD' });
    expect(connections()).toBeUndefined();
  });

  it('a request signed by a changed key, and forgetting the old key, do not', async () => {
    fake.local.set('pins', { [A]: { serviceKey: 'ee'.repeat(32), service: 'Front desk', since: 1 } });
    const first = await fake.sendFromPage({ type: 'APPROVE_REQUEST', request: await serviceRequest(A) }, PAGE);
    await approve(first['requestId'] as string);
    expect(pushes().map(p => p.msg.result)).toEqual([{ error: expect.any(String) }]);
    const second = await fake.sendFromPage({ type: 'APPROVE_REQUEST', request: await serviceRequest(A) }, PAGE);
    expect(await fake.sendFromPopup({ type: 'FORGET_PIN', requestId: second['requestId'] })).toEqual({ ok: true });
    expect(spy.signed).toEqual([]);
    expect(connections()).toBeUndefined();
  });
});

describe('the popup lists and disconnects sites; a page cannot', () => {
  const list = () => fake.sendFromPopup({ type: 'LIST_CONNECTIONS' });
  const revoke = (origin: unknown, from?: PageSender) =>
    from
      ? fake.sendFromPage({ type: 'REVOKE_CONNECTION', origin }, from)
      : fake.sendFromPopup({ type: 'REVOKE_CONNECTION', origin });

  it('lists the connected sites, oldest first', async () => {
    expect(await list()).toEqual({ connections: [] });
    await connect(PAGE_B);
    clock += 5000;
    await connect();
    expect(await list()).toEqual({
      connections: [
        { origin: B, since: Math.floor((clock - 5000) / 1000) },
        { origin: A, since: Math.floor(clock / 1000) },
      ],
    });
  });

  it('after Disconnect the site is asked about again, and gets no key until then', async () => {
    await connect();
    expect(await revoke(A)).toEqual({ ok: true });
    expect(connections()).toEqual({});
    const ack = await getKey();
    expect(ack).toEqual({ requestId: expect.any(String) });
    expect(windows()).toBe(1);
    expect(JSON.stringify(pushes())).not.toContain(pubkey);
    expect(await fake.sendFromPage({ type: 'GET_STATUS' }, PAGE)).toEqual({ connected: false });
  });

  it('Disconnect leaves the other sites, and the remembered service keys, alone', async () => {
    const ack = await fake.sendFromPage({ type: 'APPROVE_REQUEST', request: await serviceRequest(A) }, PAGE);
    await approve(ack['requestId'] as string);
    await connect(PAGE_B);
    const pins = structuredClone(fake.local.get('pins'));
    expect(pins).toEqual({ [A]: expect.objectContaining({ service: 'Front desk' }) });
    await revoke(A);
    expect(fake.local.get('pins')).toEqual(pins);
    expect(Object.keys(connections()!)).toEqual([B]);
  });

  it('disconnecting a site that is not connected changes nothing', async () => {
    await connect();
    expect(await revoke(B)).toEqual({ ok: false });
    expect(await revoke(undefined)).toEqual({ ok: false });
    expect(await revoke('__proto__')).toEqual({ ok: false });
    expect(Object.keys(connections()!)).toEqual([A]);
  });

  it('LIST_CONNECTIONS from a page is ignored', async () => {
    await connect();
    expect(await fake.sendFromPage({ type: 'LIST_CONNECTIONS' }, PAGE)).toBeUndefined();
    expect(await fake.sendFromPage({ type: 'LIST_CONNECTIONS' }, PAGE_B)).toBeUndefined();
  });

  it('REVOKE_CONNECTION from a page is ignored, even for its own site', async () => {
    await connect();
    await connect(PAGE_B);
    expect(await revoke(A, PAGE)).toBeUndefined();
    expect(await revoke(A, PAGE_B)).toBeUndefined();
    await settle();
    expect(Object.keys(connections()!).sort()).toEqual([A, B].sort());
  });
});

describe('GET_STATUS: what a page may know before it is connected', () => {
  const status = (from: PageSender) => fake.sendFromPage({ type: 'GET_STATUS' }, from);

  it('says only whether this site is connected, and opens nothing', async () => {
    expect(await status(PAGE)).toEqual({ connected: false });
    await connect();
    expect(await status(PAGE)).toEqual({ connected: true });
    expect(await status(PAGE_B)).toEqual({ connected: false });
    expect(windows()).toBe(0);
    expect(fake.chrome.tabs.sendMessage).not.toHaveBeenCalled();
  });

  it('costs the site none of its requests', async () => {
    for (let i = 0; i < 10; i++) await status(PAGE);
    expect(fake.session.has('rate_limit')).toBe(false);
  });

  it('an extension page is no site: not connected', async () => {
    await connect();
    expect(await fake.sendFromPopup({ type: 'GET_STATUS' })).toEqual({ connected: false });
  });

  it('the popup still reads the key directly', async () => {
    expect(await fake.sendFromPopup({ type: 'GET_PUBKEY' })).toEqual({ pubkey });
    expect(windows()).toBe(0);
  });
});
