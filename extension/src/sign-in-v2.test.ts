// Sign-in content version 2, in the extension: it carries `iat`, the time of signing, set when
// the person approves, and keystone-core (as WebAssembly) gives the same answers here as it
// does in Rust on every shared vector.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex } from '@noble/hashes/utils';
import { signMessage } from './crypto';
import { contentToSign, prepareSignIn } from './requests';
import {
  KeystoneCoreError,
  signInContent,
  verifyAs,
  verifySignIn,
  type Legacy,
} from '../../wasm/js/keystone-core';

const file = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../test-vectors/sign_in_v2.json', import.meta.url)), 'utf8'));

const ok = (p: Promise<unknown>) => p.then(() => true, e => {
  if (!(e instanceof KeystoneCoreError)) throw e;
  return false;
});

const ORIGIN = 'https://desk.example.com';
const NOW = 1_800_000_000;
const MAX_AGE = 300;
const MAX_SKEW = 60;
/** The Ed25519 person in the vectors (test-vectors/tools/gen_sign_in.py). */
const vectorPerson = new Uint8Array(32).fill(0x0d);
const person = new Uint8Array(32).fill(0x23);
const keyOf = (seed: Uint8Array) => bytesToHex(ed25519.getPublicKey(seed));

describe('sign-in version 2 (shared vectors)', () => {
  it('agrees with core on every case, with the old form accepted and refused', async () => {
    expect(file.max_age_secs).toBe(MAX_AGE);
    expect(file.max_skew_secs).toBe(MAX_SKEW);
    expect(file.cases.length).toBeGreaterThanOrEqual(52);
    for (const c of file.cases) {
      for (const [legacy, expected] of [['accept', c.valid], ['reject', c.valid_reject]] as [Legacy, boolean][]) {
        const valid = await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge, c.now, legacy));
        expect(valid, `${c.name} with ${legacy}`).toBe(expected);
      }
    }
  });

  it('builds the content byte for byte as core does', async () => {
    const [valid] = file.cases;
    expect(valid.name).toBe('valid');
    expect(await signInContent(valid.expected_origin, valid.expected_challenge, file.iat)).toBe(valid.signed.content);
  });

  it('signs it to the same bytes as the vectors', async () => {
    const [valid] = file.cases;
    const content = await signInContent(valid.expected_origin, valid.expected_challenge, file.iat);
    expect(signMessage(vectorPerson, 'signin', content)).toEqual(valid.signed);
  });

  it('refuses an iat that is not a whole number of seconds', async () => {
    for (const bad of [-1, 1.5, NaN, '1800000000', null, undefined]) {
      await expect(signInContent(ORIGIN, 'ab'.repeat(32), bad as number), String(bad)).rejects.toBeInstanceOf(KeystoneCoreError);
    }
  });
});

describe('the extension dates a sign-in when the person approves it', () => {
  const challenge = 'ab'.repeat(32);

  it('a waiting sign-in holds no signed text yet', async () => {
    const p = await prepareSignIn(challenge, ORIGIN);
    expect(p).toEqual({ kind: 'sign-in', origin: ORIGIN, challenge });
  });

  it('iat is the time of approval, not the time the page asked', async () => {
    const p = await prepareSignIn(challenge, ORIGIN);
    // The window stayed open for ten minutes before the person approved.
    const approvedAt = NOW + 600;
    const { kind, content } = await contentToSign(p, {}, approvedAt);
    expect(kind).toBe('signin');
    expect(JSON.parse(content)).toEqual({ kind: 'keystone.signin', v: 2, origin: ORIGIN, challenge, iat: approvedAt });
    expect(content).toBe(await signInContent(ORIGIN, challenge, approvedAt));

    const signed = signMessage(person, kind, content);
    expect(await verifySignIn(signed, ORIGIN, challenge, approvedAt, 'reject')).toBe(keyOf(person));
    expect(await verifyAs(signed, 'signin', 'reject')).toBe('domain');
  });

  it('a service takes it for five minutes, and no longer', async () => {
    const { kind, content } = await contentToSign(await prepareSignIn(challenge, ORIGIN), {}, NOW);
    const signed = signMessage(person, kind, content);
    for (const legacy of ['accept', 'reject'] as Legacy[]) {
      const at = (now: number) => ok(verifySignIn(signed, ORIGIN, challenge, now, legacy));
      expect(await at(NOW)).toBe(true);
      expect(await at(NOW + MAX_AGE)).toBe(true);
      expect(await at(NOW + MAX_AGE + 1)).toBe(false);
      expect(await at(NOW - MAX_SKEW)).toBe(true);
      expect(await at(NOW - MAX_SKEW - 1)).toBe(false);
      expect(await ok(verifySignIn(signed, 'https://other.example.com', challenge, NOW, legacy))).toBe(false);
    }
  });

  it('with no time given, it uses the clock', async () => {
    const before = Math.floor(Date.now() / 1000);
    const { content } = await contentToSign(await prepareSignIn(challenge, ORIGIN), {});
    const { iat } = JSON.parse(content);
    expect(iat).toBeGreaterThanOrEqual(before);
    expect(iat).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
    expect(await verifySignIn(signMessage(person, 'signin', content), ORIGIN, challenge)).toBe(keyOf(person));
  });
});
