// The encrypted key blob: the v3 format, the readers for the two older formats, and the move
// from an old blob to v3. Argon2id is slow on purpose, so these tests take a while.

import { beforeAll, describe, expect, it } from 'vitest';
import { argon2id } from '@noble/hashes/argon2';
import {
  ARGON2_PARAMS,
  KeyFormatError,
  decryptSeed,
  encryptSeed,
  keyBlobVersion,
  openStoredSeed,
} from './crypto';
import { FIXTURE_PASSWORD, FIXTURE_SEED, V1_BLOB, V2_BLOB } from './key-blob.fixtures';

const SLOW = 120_000;
const enc = new TextEncoder();
const toBytes = (b64: string) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
const toB64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

// One v3 blob for the tests that only read one: each Argon2id run costs seconds.
let V3_BLOB = '';
beforeAll(async () => {
  V3_BLOB = await encryptSeed(FIXTURE_SEED, FIXTURE_PASSWORD);
}, SLOW);

// A v1 blob with a chosen salt, built the way the first builds built it.
async function makeV1(salt: Uint8Array): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(FIXTURE_PASSWORD), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(salt), iterations: 300_000, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, new Uint8Array(FIXTURE_SEED)));
  const blob = new Uint8Array(76);
  blob.set(salt, 0);
  blob.set(nonce, 16);
  blob.set(ct, 28);
  return toB64(blob);
}

// Opens a v3 blob by hand, once for each additional data the caller wants tried.
async function openV3By(blob: Uint8Array, aads: Uint8Array[]): Promise<(Uint8Array | null)[]> {
  const raw = argon2id(enc.encode(FIXTURE_PASSWORD), blob.slice(1, 17), { m: 65536, t: 3, p: 1, dkLen: 32 });
  const key = await crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, ['decrypt']);
  return Promise.all(
    aads.map(aad =>
      crypto.subtle
        .decrypt(
          { name: 'AES-GCM', iv: new Uint8Array(blob.slice(17, 29)), additionalData: new Uint8Array(aad) },
          key,
          new Uint8Array(blob.slice(29)),
        )
        .then(pt => new Uint8Array(pt), () => null),
    ),
  );
}

describe('Argon2id parameters', () => {
  it('are 64 MiB, 3 passes, 1 lane, 32 bytes', () => {
    expect(ARGON2_PARAMS).toEqual({ m: 65536, t: 3, p: 1, dkLen: 32 });
    expect(Object.isFrozen(ARGON2_PARAMS)).toBe(true);
  });
});

describe('v3 blob', () => {
  it('is 0x03 || salt(16) || nonce(12) || ct(48) and opens again', async () => {
    const blob = toBytes(V3_BLOB);
    expect(blob.length).toBe(77);
    expect(blob[0]).toBe(0x03);
    expect(await decryptSeed(toB64(blob), FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
  }, SLOW);

  it('uses a fresh salt and nonce each time', async () => {
    const a = toBytes(V3_BLOB);
    const b = toBytes(await encryptSeed(FIXTURE_SEED, FIXTURE_PASSWORD));
    expect(a.slice(1, 17)).not.toEqual(b.slice(1, 17));
    expect(a.slice(17, 29)).not.toEqual(b.slice(17, 29));
  }, SLOW);

  it('binds the whole 29-byte header as additional data, not the version byte alone', async () => {
    const blob = toBytes(V3_BLOB);
    const [whole, versionOnly, none] = await openV3By(blob, [blob.slice(0, 29), blob.slice(0, 1), new Uint8Array(0)]);
    expect(whole).toEqual(FIXTURE_SEED);
    expect(versionOnly).toBeNull();
    expect(none).toBeNull();
  }, SLOW);

  it('does not open when relabelled as v2', async () => {
    const blob = toBytes(V3_BLOB);
    blob[0] = 0x02;
    await expect(decryptSeed(toB64(blob), FIXTURE_PASSWORD)).rejects.toThrow('Wrong password or corrupted key');
  }, SLOW);

  it('does not open a v2 blob relabelled as v3', async () => {
    const blob = toBytes(V2_BLOB);
    blob[0] = 0x03;
    await expect(decryptSeed(toB64(blob), FIXTURE_PASSWORD)).rejects.toThrow('Wrong password or corrupted key');
  }, SLOW);

  it('refuses the wrong password', async () => {
    await expect(decryptSeed(V3_BLOB, FIXTURE_PASSWORD + 'x')).rejects.toThrow('Wrong password or corrupted key');
  }, SLOW);
});

describe('reading older blobs', () => {
  it('opens a v1 blob (76 bytes, PBKDF2)', async () => {
    expect(keyBlobVersion(V1_BLOB)).toBe(1);
    expect(await decryptSeed(V1_BLOB, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
  });

  it('opens a v2 blob (0x02, Argon2id, no additional data)', async () => {
    expect(keyBlobVersion(V2_BLOB)).toBe(2);
    expect(await decryptSeed(V2_BLOB, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
  }, SLOW);

  it('reads 76 bytes as v1 even when the first byte is 0x03 or 0x02', async () => {
    for (const first of [0x03, 0x02]) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      salt[0] = first;
      const blob = await makeV1(salt);
      expect(keyBlobVersion(blob)).toBe(1);
      expect(await decryptSeed(blob, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
    }
  });

  it('refuses every other shape', async () => {
    const v3 = toBytes(V3_BLOB);
    const other = (first: number) => { const b = v3.slice(); b[0] = first; return toB64(b); };
    const shapes = [
      other(0x00),
      other(0x01),
      other(0x04),
      other(0xff),
      toB64(v3.slice(0, 75)),
      toB64(new Uint8Array([...v3, 0])),
      toB64(new Uint8Array([0x03])),
      '',
      'not base64 !',
    ];
    for (const shape of shapes) {
      expect(() => keyBlobVersion(shape)).toThrow('Unknown key format');
      await expect(decryptSeed(shape, FIXTURE_PASSWORD)).rejects.toThrow('Unknown key format');
    }
  }, SLOW);
});

describe('opening the stored key', () => {
  for (const [name, legacy] of [['v1', V1_BLOB], ['v2', V2_BLOB]] as const) {
    it(`moves a ${name} blob to v3, and the new blob opens`, async () => {
      const opened = await openStoredSeed({ encryptedSeed: legacy }, FIXTURE_PASSWORD);
      expect(opened.seed).toEqual(FIXTURE_SEED);
      expect(opened.migrated?.keyFormat).toBe(3);
      const blob = opened.migrated!.encryptedSeed;
      expect(keyBlobVersion(blob)).toBe(3);
      expect(await decryptSeed(blob, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
    }, SLOW);

    it(`leaves a ${name} blob alone when the password is wrong`, async () => {
      await expect(openStoredSeed({ encryptedSeed: legacy }, 'not-the-password')).rejects.toThrow(
        'Wrong password or corrupted key',
      );
    }, SLOW);

    it(`refuses a ${name} blob once keyFormat is 3, before trying the password`, async () => {
      const attempt = openStoredSeed({ encryptedSeed: legacy, keyFormat: 3 }, FIXTURE_PASSWORD);
      await expect(attempt).rejects.toBeInstanceOf(KeyFormatError);
      await expect(attempt).rejects.toThrow('older key format');
    }, SLOW);
  }

  it('opens a v3 blob with keyFormat 3 and writes nothing', async () => {
    const encryptedSeed = V3_BLOB;
    const opened = await openStoredSeed({ encryptedSeed, keyFormat: 3 }, FIXTURE_PASSWORD);
    expect(opened.seed).toEqual(FIXTURE_SEED);
    expect(opened.migrated).toBeUndefined();
  }, SLOW);

  it('records keyFormat 3 for a v3 blob stored without it, keeping the blob', async () => {
    const encryptedSeed = V3_BLOB;
    const opened = await openStoredSeed({ encryptedSeed }, FIXTURE_PASSWORD);
    expect(opened.migrated).toEqual({ encryptedSeed, keyFormat: 3 });
  }, SLOW);

  it('refuses a keyFormat it does not know', async () => {
    const encryptedSeed = V3_BLOB;
    for (const keyFormat of [4, 2, '3', null]) {
      await expect(openStoredSeed({ encryptedSeed, keyFormat }, FIXTURE_PASSWORD)).rejects.toBeInstanceOf(
        KeyFormatError,
      );
    }
  }, SLOW);

  it('refuses a stored blob of an unknown shape', async () => {
    await expect(openStoredSeed({ encryptedSeed: 'AAAA' }, FIXTURE_PASSWORD)).rejects.toBeInstanceOf(KeyFormatError);
  });
});
