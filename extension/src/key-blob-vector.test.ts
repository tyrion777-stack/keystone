// The shared v3 key blob vectors (test-vectors/key_blob_v3.json), made in Python by
// test-vectors/tools/gen_key_blob_v3.py. The phone app reads the same file, so a backup made by
// one opens in the other.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { bytesToHex } from '@noble/hashes/utils';
import { ARGON2_PARAMS, decryptSeed, getPublicKeyHex, keyBlobVersion } from './crypto';

const SLOW = 120_000;

interface Valid { name: string; password: string; seed: string; pubkey: string; blob: string }
interface Invalid { name: string; password: string; blob: string; why: string }
const file = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../test-vectors/key_blob_v3.json', import.meta.url)), 'utf8')) as {
  argon2id: { m_kib: number; t: number; p: number; dk_len: number };
  valid: Valid[];
  invalid: Invalid[];
};

describe('v3 key blob (shared vectors)', () => {
  it('names the Argon2id parameters this build uses', () => {
    expect(file.argon2id).toEqual({
      m_kib: ARGON2_PARAMS.m, t: ARGON2_PARAMS.t, p: ARGON2_PARAMS.p, dk_len: ARGON2_PARAMS.dkLen,
    });
  });

  it('has cases of both kinds', () => {
    expect(file.valid.length).toBeGreaterThanOrEqual(2);
    expect(file.invalid.length).toBeGreaterThanOrEqual(10);
  });

  for (const v of file.valid) {
    it(`opens: ${v.name}`, async () => {
      expect(keyBlobVersion(v.blob)).toBe(3);
      const seed = await decryptSeed(v.blob, v.password);
      expect(bytesToHex(seed)).toBe(v.seed);
      expect(getPublicKeyHex(seed)).toBe(v.pubkey);
    }, SLOW);
  }

  for (const v of file.invalid) {
    it(`refuses: ${v.name}`, async () => {
      await expect(decryptSeed(v.blob, v.password)).rejects.toThrow();
    }, SLOW);
  }
});
