// The sites the person has connected (src/connections.ts), kept in chrome.storage.local.
import { beforeEach, describe, expect, it } from 'vitest';
import { installFakeChrome } from './test/fake-chrome';
import { connectSite, isConnected, listConnections, loadConnections, revokeConnection } from './connections';

const fake = installFakeChrome();
const A = 'https://desk.example.com';
const B = 'https://other.example.com';

beforeEach(() => fake.local.clear());

describe('connections', () => {
  it('nothing is connected to begin with', async () => {
    expect(await loadConnections()).toEqual({});
    expect(await isConnected(A)).toBe(false);
  });

  it('connects a site, with the time, under its exact origin', async () => {
    await connectSite(A, 1000);
    expect(fake.local.get('connections')).toEqual({ [A]: { since: 1000 } });
    expect(await isConnected(A)).toBe(true);
    expect(await isConnected(B)).toBe(false);
    expect(await isConnected(`${A}:8443`)).toBe(false);
  });

  it('connecting again keeps the first time and anything else in the record', async () => {
    fake.local.set('connections', { [A]: { since: 1000, keyId: 'main' } });
    await connectSite(A, 2000);
    await connectSite(B, 2000);
    expect(fake.local.get('connections')).toEqual({ [A]: { since: 1000, keyId: 'main' }, [B]: { since: 2000 } });
  });

  it('revoking removes that site only, and says whether there was one', async () => {
    await connectSite(A, 1000);
    await connectSite(B, 1001);
    expect(await revokeConnection(A)).toBe(true);
    expect(await revokeConnection(A)).toBe(false);
    expect(fake.local.get('connections')).toEqual({ [B]: { since: 1001 } });
  });

  it('entries that are not well formed are not connections', async () => {
    fake.local.set('connections', {
      [A]: { since: 'now' }, [B]: { since: 5 }, 'https://c.example.com': null, 'https://d.example.com': { since: NaN },
    });
    expect(await loadConnections()).toEqual({ [B]: { since: 5 } });
    for (const bad of [null, 'x', 7, [A]]) {
      fake.local.set('connections', bad);
      expect(await loadConnections()).toEqual({});
    }
  });

  it('names an object inherits are not connections', async () => {
    fake.local.set('connections', { [A]: { since: 1 } });
    for (const name of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      expect(await isConnected(name), name).toBe(false);
      expect(await revokeConnection(name), name).toBe(false);
    }
  });

  it('lists oldest first', async () => {
    expect(listConnections({ [A]: { since: 9 }, [B]: { since: 3 } })).toEqual([
      { origin: B, since: 3 },
      { origin: A, since: 9 },
    ]);
  });
});
