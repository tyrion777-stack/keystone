// Requests waiting for the person live in chrome.storage.session, not in the worker's memory:
// Chrome stops an idle worker after about 30 s, and the approval window can stay open longer.
// A record that is missing, malformed or past its time is the same as no request at all.
import { beforeEach, describe, expect, it } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';
import {
  REQUEST_TTL_MS,
  StoreUnavailable,
  getRequest,
  openRequests,
  putRequest,
  requestForWindow,
  setRequestWindow,
  sweepExpired,
  takeRequest,
  type RequestRecord,
} from './pending-store';
import { Refused } from './requests';

const fake = installFakeChrome();
const realSession = fake.chrome.storage.session;
const T0 = 1_700_000_000_000;

function record(over: Partial<RequestRecord> = {}): RequestRecord {
  return {
    pending: { kind: 'sign-in', origin: 'https://desk.example.com', challenge: 'ab'.repeat(16), content: '{}' },
    origin: 'https://desk.example.com',
    tabId: 7,
    frameId: 0,
    documentId: 'DOC1',
    windowId: null,
    expiresAt: T0 + REQUEST_TTL_MS,
    ...over,
  };
}

beforeEach(() => {
  fake.session.clear();
  fake.chrome.storage.session = realSession;
});

describe('the record', () => {
  it('lives for 120 s', () => {
    expect(REQUEST_TTL_MS).toBe(120_000);
  });

  it('is stored as req_<id> and read back whole', async () => {
    await putRequest('r1', record());
    expect(fake.session.get('req_r1')).toEqual(record());
    expect(await getRequest('r1', T0 + 1)).toEqual(record());
  });

  it('gets its window once the window exists', async () => {
    await putRequest('r1', record());
    expect(await setRequestWindow('r1', 42, T0)).toBe(true);
    expect((await getRequest('r1', T0))?.windowId).toBe(42);
    expect(await requestForWindow(42, T0)).toEqual(['r1', record({ windowId: 42 })]);
    expect(await requestForWindow(43, T0)).toBeNull();
  });

  it('setRequestWindow does not bring back a request that was already decided', async () => {
    expect(await setRequestWindow('gone', 42, T0)).toBe(false);
    expect(fake.session.size).toBe(0);
  });
});

describe('missing, expired or malformed means no request', () => {
  it('missing', async () => {
    expect(await getRequest('nope', T0)).toBeNull();
    expect(await takeRequest('nope', T0)).toBeNull();
  });

  it('expired at 120 s exactly', async () => {
    await putRequest('r1', record());
    expect(await getRequest('r1', T0 + REQUEST_TTL_MS - 1)).not.toBeNull();
    expect(await getRequest('r1', T0 + REQUEST_TTL_MS)).toBeNull();
    expect(await takeRequest('r1', T0 + REQUEST_TTL_MS)).toBeNull();
  });

  it('a record that claims to live longer than 120 s from now is not trusted', async () => {
    await putRequest('r1', record({ expiresAt: T0 + REQUEST_TTL_MS + 1 }));
    expect(await getRequest('r1', T0)).toBeNull();
  });

  it('malformed', async () => {
    const good = record();
    const bad: unknown[] = [
      null,
      'x',
      { ...good, tabId: '7' },
      { ...good, documentId: 5 },
      { ...good, frameId: undefined },
      { ...good, expiresAt: 'soon' },
      { ...good, windowId: 'w' },
      { ...good, origin: 'https://elsewhere.example.com' },
      { ...good, pending: null },
      { ...good, pending: { kind: 'sign-in' } },
      // The shape 1.4-1 stored: the bare request, with no tab to answer and no expiry.
      good.pending,
    ];
    for (const b of bad) {
      fake.session.set('req_r1', b);
      expect(await getRequest('r1', T0), JSON.stringify(b)).toBeNull();
      expect(await takeRequest('r1', T0), JSON.stringify(b)).toBeNull();
    }
  });
});

describe('takeRequest', () => {
  it('hands the record over once: the second taker gets nothing', async () => {
    await putRequest('r1', record());
    expect(await takeRequest('r1', T0)).toEqual(record());
    expect(fake.session.has('req_r1')).toBe(false);
    expect(await takeRequest('r1', T0)).toBeNull();
  });
});

describe('openRequests', () => {
  it('lists the live requests only', async () => {
    await putRequest('r1', record());
    await putRequest('r2', record({ expiresAt: T0 - 1 }));
    fake.session.set('req_r3', 'junk');
    fake.session.set('session', { seed: [], exp: 0 });
    expect(await openRequests(T0)).toEqual([['r1', record()]]);
  });
});

describe('sweepExpired', () => {
  it('removes expired and malformed records, and returns the expired ones so their windows can be closed', async () => {
    await putRequest('live', record());
    await putRequest('old', record({ windowId: 9, expiresAt: T0 - 1 }));
    fake.session.set('req_junk', { windowId: 5 });
    fake.session.set('session', { seed: [], exp: 0 });
    fake.session.set('rate_limit', {});
    const swept = await sweepExpired(T0);
    expect(swept).toEqual([['old', record({ windowId: 9, expiresAt: T0 - 1 })]]);
    expect([...fake.session.keys()].sort()).toEqual(['rate_limit', 'req_live', 'session']);
  });
});

describe('storage.session unavailable', () => {
  const broken = () => {
    const fail = async () => {
      throw new Error('storage.session is not available');
    };
    fake.chrome.storage.session = { get: fail, set: fail, remove: fail } as typeof realSession;
  };

  it('putRequest and openRequests refuse', async () => {
    broken();
    await expect(putRequest('r1', record())).rejects.toBeInstanceOf(StoreUnavailable);
    await expect(openRequests(T0)).rejects.toBeInstanceOf(StoreUnavailable);
    expect(new StoreUnavailable()).toBeInstanceOf(Refused);
  });

  it('refuses when the area does not exist at all', async () => {
    fake.chrome.storage.session = undefined as unknown as typeof realSession;
    await expect(putRequest('r1', record())).rejects.toBeInstanceOf(StoreUnavailable);
    await expect(openRequests(T0)).rejects.toBeInstanceOf(StoreUnavailable);
  });

  it('reading a request finds nothing, so nothing is signed', async () => {
    broken();
    expect(await getRequest('r1', T0)).toBeNull();
    expect(await takeRequest('r1', T0)).toBeNull();
    expect(await requestForWindow(1, T0)).toBeNull();
    expect(await sweepExpired(T0)).toEqual([]);
  });

  it('a record that cannot be removed is not handed over', async () => {
    await putRequest('r1', record());
    const real = fake.chrome.storage.session;
    fake.chrome.storage.session = {
      ...real,
      remove: async () => {
        throw new Error('no');
      },
    };
    // If it stayed in the store it could be approved a second time.
    expect(await takeRequest('r1', T0)).toBeNull();
  });
});
