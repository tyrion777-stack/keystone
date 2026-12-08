// Approval fatigue: a site that can open approval windows at will can keep asking until the
// person clicks Approve to make it stop. The limiter refuses instead of queueing: one open
// window per site, three windows in all, and a per-site budget of three requests that refills
// one per 20 s and is emptied when the person says no.
import { beforeEach, describe, expect, it } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';
import { LIMITS, admit, admitRequest, emptyBucket, requestDenied, type Buckets } from './rate-limit';

const A = 'https://desk.example.com';
const B = 'https://other.example.com';
const T0 = 1_700_000_000_000;

function admitted(buckets: Buckets, open: string[], origin: string, now: number): Buckets {
  const v = admit(buckets, open, origin, now);
  if (!v.ok) throw new Error(`refused: ${v.reason}`);
  return v.buckets;
}

describe('the approved constants', () => {
  it('capacity 3, one token per 20 s, three windows in all', () => {
    expect(LIMITS).toEqual({ capacity: 3, refillMs: 20_000, maxWindows: 3 });
    expect(Object.isFrozen(LIMITS)).toBe(true);
  });
});

describe('one open window per site', () => {
  it('refuses a second request while the first window is open, and takes no token for it', () => {
    const b = admitted({}, [], A, T0);
    const v = admit(b, [A], A, T0 + 1);
    expect(v).toEqual({ ok: false, reason: expect.stringMatching(/already waiting/) });
    // The refused request cost nothing: two more are admitted once the window is closed.
    const b2 = admitted(b, [], A, T0 + 2);
    admitted(b2, [], A, T0 + 3);
  });

  it('another site is not affected', () => {
    const b = admitted({}, [], A, T0);
    expect(admit(b, [A], B, T0).ok).toBe(true);
  });
});

describe('three windows in all', () => {
  it('refuses a fourth site while three windows are open', () => {
    const open = ['https://a.example.com', 'https://b.example.com', 'https://c.example.com'];
    expect(admit({}, open, A, T0)).toEqual({ ok: false, reason: expect.stringMatching(/too many/i) });
    expect(admit({}, open.slice(0, 2), A, T0).ok).toBe(true);
  });
});

describe('the per-site bucket', () => {
  it('admits three requests at once and refuses the fourth', () => {
    let b: Buckets = {};
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, T0 + i);
    expect(admit(b, [], A, T0 + 3)).toEqual({ ok: false, reason: expect.stringMatching(/too many/i) });
    // Another site has its own bucket.
    expect(admit(b, [], B, T0 + 3).ok).toBe(true);
  });

  it('refills one token per 20 s, never past three', () => {
    let b: Buckets = {};
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, T0);
    expect(admit(b, [], A, T0 + 19_999).ok).toBe(false);
    b = admitted(b, [], A, T0 + 20_000);
    expect(admit(b, [], A, T0 + 20_001).ok).toBe(false);
    // A long wait fills it to three, not more.
    const later = T0 + 3_600_000;
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, later);
    expect(admit(b, [], A, later).ok).toBe(false);
  });

  it('a refused request does not push the refill back', () => {
    let b: Buckets = {};
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, T0);
    for (let t = 1000; t < 20_000; t += 1000) expect(admit(b, [], A, T0 + t).ok).toBe(false);
    expect(admit(b, [], A, T0 + 20_000).ok).toBe(true);
  });

  it('Deny empties the bucket: nothing more for 20 s', () => {
    let b = admitted({}, [], A, T0);
    b = emptyBucket(b, A, T0 + 500);
    expect(admit(b, [], A, T0 + 501).ok).toBe(false);
    expect(admit(b, [], A, T0 + 20_499).ok).toBe(false);
    b = admitted(b, [], A, T0 + 20_500);
    expect(admit(b, [], A, T0 + 20_501).ok).toBe(false);
  });

  it('a clock that goes backwards gives no tokens', () => {
    let b: Buckets = {};
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, T0);
    expect(admit(b, [], A, T0 - 3_600_000).ok).toBe(false);
  });

  it('a bucket that is not two finite numbers counts as empty', () => {
    for (const bad of [null, 'x', {}, { tokens: 'many', at: T0 }, { tokens: Infinity, at: T0 }, { tokens: 99, at: NaN }]) {
      expect(admit({ [A]: bad } as unknown as Buckets, [], A, T0).ok).toBe(false);
    }
    // More tokens than the capacity are cut down to it.
    let b = { [A]: { tokens: 99, at: T0 } } as Buckets;
    for (let i = 0; i < 3; i++) b = admitted(b, [], A, T0);
    expect(admit(b, [], A, T0).ok).toBe(false);
  });

  it('forgets sites whose bucket is full again, so the state stays small', () => {
    let b = admitted({}, [], A, T0);
    b = admitted(b, [], B, T0 + 60_000);
    expect(Object.keys(b)).toEqual([B]);
  });
});

describe('kept in storage.session, so a restarted worker does not forget', () => {
  const fake = installFakeChrome();
  beforeEach(() => fake.session.clear());

  it('admitRequest reads and writes the buckets there', async () => {
    for (let i = 0; i < 3; i++) expect(await admitRequest(A, [], T0)).toBeNull();
    expect(fake.session.has('rate_limit')).toBe(true);
    expect(await admitRequest(A, [], T0 + 1)).toMatch(/too many/i);
  });

  it('requestDenied empties the site’s bucket there', async () => {
    expect(await admitRequest(A, [], T0)).toBeNull();
    await requestDenied(A, T0 + 1);
    expect(await admitRequest(A, [], T0 + 2)).toMatch(/too many/i);
    expect(await admitRequest(A, [], T0 + 20_001)).toBeNull();
  });

  it('state that is not an object is treated as no history', async () => {
    fake.session.set('rate_limit', 'garbage');
    expect(await admitRequest(A, [], T0)).toBeNull();
  });
});
