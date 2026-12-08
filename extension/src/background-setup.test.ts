import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { encryptSeed } from './crypto';
import { installFakeChrome } from './test/fake-chrome';

// Each setup or unlock runs Argon2id (64 MiB, t=3) in pure JS, about 2-3 s per run, and a
// test here runs up to three of them: far past vitest's 5 s default.
vi.setConfig({ testTimeout: 60_000 });

const fake = installFakeChrome();
beforeAll(async () => {
  await import('./background');
});
beforeEach(() => {
  fake.local.clear();
  fake.session.clear();
});

const LONG = 'twelve chars';
const SEED_HEX = '11'.repeat(32);

describe('setup refuses a password under 12 characters', () => {
  for (const type of ['SETUP_GENERATE', 'SETUP_IMPORT'] as const) {
    it(`${type}: 11 characters stores nothing and opens no session`, async () => {
      const r = await fake.sendFromPopup({ type, password: 'a'.repeat(11), privkeyHex: SEED_HEX });
      expect(r['ok']).toBe(false);
      expect(r['error']).toMatch(/at least 12/);
      expect(r['privkeyHex']).toBeUndefined();
      expect(fake.local.size).toBe(0);
      expect(fake.session.size).toBe(0);
    });

    it(`${type}: 11 emoji (22 UTF-16 units) is still 11 characters`, async () => {
      const r = await fake.sendFromPopup({ type, password: '\u{1F511}'.repeat(11), privkeyHex: SEED_HEX });
      expect(r['ok']).toBe(false);
      expect(fake.local.size).toBe(0);
    });

    it(`${type}: a missing password is refused`, async () => {
      const r = await fake.sendFromPopup({ type, privkeyHex: SEED_HEX });
      expect(r['ok']).toBe(false);
      expect(fake.local.size).toBe(0);
    });

    it(`${type}: 12 characters sets up and unlocks`, async () => {
      const r = await fake.sendFromPopup({ type, password: LONG, privkeyHex: SEED_HEX });
      expect(r['ok']).toBe(true);
      expect(fake.local.has('encryptedSeed')).toBe(true);
      await fake.sendFromPopup({ type: 'LOCK' });
      const u = await fake.sendFromPopup({ type: 'UNLOCK', password: LONG });
      expect(u['ok']).toBe(true);
    });
  }

  it('does not normalise the password', async () => {
    const composed = 'é'.repeat(12);
    const decomposed = composed.normalize('NFD');
    expect(decomposed).not.toBe(composed);
    await fake.sendFromPopup({ type: 'SETUP_IMPORT', privkeyHex: SEED_HEX, password: composed });
    await fake.sendFromPopup({ type: 'LOCK' });
    expect((await fake.sendFromPopup({ type: 'UNLOCK', password: decomposed }))['ok']).toBe(false);
    expect((await fake.sendFromPopup({ type: 'UNLOCK', password: composed }))['ok']).toBe(true);
  });
});

describe('a key stored under an older, shorter password', () => {
  it('still unlocks', async () => {
    const seed = new Uint8Array(32).fill(0x11);
    fake.local.set('encryptedSeed', await encryptSeed(seed, 'short pw'));
    fake.local.set('pubkeyHex', 'stored');
    const u = await fake.sendFromPopup({ type: 'UNLOCK', password: 'short pw' });
    expect(u['ok']).toBe(true);
    expect(fake.session.has('session')).toBe(true);
  });
});
