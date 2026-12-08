// Pairing (docs/PAIRING.md) through keystone-core's WebAssembly build and its JavaScript
// wrapper, against the shared vectors: this side must agree with core on every case, and a
// whole pairing must run on the wrapper alone.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexToBytes } from '@noble/hashes/utils.js';
import { getPublicKeyHex, signMessage } from './crypto';
import { GUARD } from './keystone-core-pairing.guard';
import {
  KeystoneCoreError,
  pairClaim,
  pairCode,
  pairConfirm,
  pairConfirmContent,
  pairContent,
  pairIssue,
  pairOpen,
  pairSeal,
  verifyPairClaim,
  verifyRequest,
  type Legacy,
  type PairingSession,
  type SignedMessage,
} from '../../../wasm/js/keystone-core';

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../../test-vectors/pairing.json', import.meta.url)), 'utf8'),
);

const ok = (p: Promise<unknown>) => p.then(() => true, e => {
  if (!(e instanceof KeystoneCoreError)) throw e;
  return false;
});

const BOTH: Legacy[] = ['accept', 'reject'];
const ESK = hexToBytes(file.keys.esk_x25519_private_hex);

describe('pairing vectors (WebAssembly)', () => {
  it('agrees with core on every pair request, with old-form signatures accepted or not', async () => {
    expect(file.requests.length).toBeGreaterThanOrEqual(25);
    for (const c of file.requests) {
      for (const legacy of BOTH) {
        expect(await ok(verifyRequest(c.signed, c.now, legacy)), `${c.name} ${legacy}`).toBe(c.valid);
      }
    }
  });

  it('gives a pair request no approval to sign, and every other request one', async () => {
    const pair = await verifyRequest(file.request, file.now, 'reject');
    expect(pair.request.purpose).toBe('pair');
    expect(pair.request.pairing_id).toBe(file.issue.pairing_id);
    expect(pair.request.channel).toBe(file.issue.pairing_id);
    expect(pair.approvalContent).toBeNull();
    const link = file.requests.find((c: { name: string }) => c.name === 'link_with_32_byte_nonce_and_reply');
    expect(typeof (await verifyRequest(link.signed, link.now)).approvalContent).toBe('string');
  });

  it('builds claim content byte for byte', async () => {
    for (const c of file.claim_contents) {
      expect(await pairContent(file.request, c.pubkey, hexToBytes(c.nonce), c.ts), c.alg).toBe(c.content);
    }
  });

  it('agrees with core on every claim, for Ed25519 and P-256 phone keys', async () => {
    expect(file.claims.length).toBeGreaterThanOrEqual(77);
    const valid = { ed25519: 0, p256: 0 };
    for (const c of file.claims) {
      const result = await verifyPairClaim(c.claim, file.request, c.now).catch(e => {
        if (!(e instanceof KeystoneCoreError)) throw e;
        return null;
      });
      expect(result !== null, c.name).toBe(c.valid);
      if (result === null) continue;
      expect(result, c.name).toEqual({ newKey: c.new_key, claimHash: c.claim_hash, fingerprint: c.fingerprint });
      // The existing device is never handed the code.
      expect(Object.keys(result)).not.toContain('code');
      expect(await pairCode(result.claimHash), c.name).toBe(c.code);
      valid[c.alg as 'ed25519' | 'p256']++;
    }
    expect(valid.ed25519).toBeGreaterThanOrEqual(5);
    expect(valid.p256).toBeGreaterThanOrEqual(5);
  });

  it('computes every code, zeros kept, and refuses what is not a claim hash', async () => {
    for (const c of file.codes) expect(await pairCode(c.claim_hash)).toBe(c.code);
    expect(file.codes.some((c: { code: string }) => c.code.startsWith('00000'))).toBe(true);
    for (const c of file.bad_code_inputs) expect(await ok(pairCode(c.claim_hash)), c.note).toBe(false);
  });

  it('builds confirm content byte for byte', async () => {
    const c = file.confirm_content;
    expect(await pairConfirmContent(c.pairing_id, c.claim_hash)).toBe(c.content);
    expect(await ok(pairConfirmContent('nope', c.claim_hash))).toBe(false);
  });

  it('seals byte for byte, and takes exactly 44 random bytes', async () => {
    for (const c of file.seals) {
      const random = hexToBytes(c.random_hex);
      expect(await pairSeal(c.claim, c.epk, c.pairing_id, random), c.alg).toBe(c.envelope);
      expect(await pairOpen(c.envelope, ESK, c.pairing_id)).toEqual(c.claim);
      for (const bad of [new Uint8Array(0), random.slice(0, 43), new Uint8Array(45)]) {
        expect(await ok(pairSeal(c.claim, c.epk, c.pairing_id, bad))).toBe(false);
      }
    }
  });

  it('agrees with core on every envelope', async () => {
    expect(file.envelopes.length).toBeGreaterThanOrEqual(35);
    for (const c of file.envelopes) {
      const claim = await pairOpen(c.envelope, ESK, c.pairing_id).catch(e => {
        if (!(e instanceof KeystoneCoreError)) throw e;
        return null;
      });
      expect(claim !== null, c.name).toBe(c.valid);
      if (claim !== null) expect(claim, c.name).toEqual(c.claim);
    }
    const [good] = file.envelopes;
    for (const esk of [new Uint8Array(0), ESK.slice(0, 31), new Uint8Array(33)]) {
      expect(await ok(pairOpen(good.envelope, esk, good.pairing_id))).toBe(false);
    }
  });

  it('issues exactly as core does, and takes exactly 48 random bytes', async () => {
    const i = file.issue;
    const params = { service: i.service, origin: i.origin, relay: i.relay, account: i.account, initKey: i.init_key };
    const random = hexToBytes(i.random_hex);
    const issued = await pairIssue(params, random, i.now);
    expect(issued.pairingId).toBe(i.pairing_id);
    expect(issued.claimToken).toBe(i.claim_token);
    expect(issued.request).toBe(i.request_content);
    expect(JSON.stringify(issued.session)).toContain(i.token_hash);
    expect(JSON.stringify(issued.session)).not.toContain(i.claim_token);
    for (const bad of [new Uint8Array(0), random.slice(0, 47), random.slice(0, 32), new Uint8Array(49)]) {
      expect(await ok(pairIssue(params, bad, i.now))).toBe(false);
    }
    expect(await ok(pairIssue({ ...params, lifetimeSecs: 121 }, random, i.now))).toBe(false);
  });
});

describe('a whole pairing on the wrapper', () => {
  const seed = (name: string) => hexToBytes(file.keys[`${name}_private_hex`]);
  const desk = seed('service_ed25519');
  const existing = seed('init_ed25519');
  const phone = seed('phone_ed25519');
  const now: number = file.now;
  const random = (n: number, fill: number) => new Uint8Array(n).fill(fill);

  async function untilPending() {
    const issued = await pairIssue(
      {
        service: 'Front desk', origin: 'https://desk.example.com', relay: 'wss://relay.example.com',
        account: 'account-0001', initKey: getPublicKeyHex(existing),
      },
      hexToBytes(file.issue.random_hex),
      now,
    );
    const request = signMessage(desk, 'request', issued.request);
    expect(request).toEqual(file.request);

    // The new device: check, claim, seal, and show a code.
    const claim = signMessage(phone, 'pair', await pairContent(request, getPublicKeyHex(phone), random(16, 0xa7), now + 5));
    const code = await pairCode(claim.content_hash);
    const envelope = await pairSeal(claim, file.keys.epk_hex, issued.pairingId, random(44, 0x51));

    // The existing device: open, check, hand in.
    const opened = await pairOpen(envelope, ESK, issued.pairingId);
    const checked = await verifyPairClaim(opened, request, now + 6);
    expect(checked.newKey).toBe(getPublicKeyHex(phone));
    return { issued, request, claim: opened, code, checked };
  }

  it('adds the device when the person types the code the new device shows', async () => {
    const { issued, claim, code, checked } = await untilPending();
    const claimed = await pairClaim(issued.session, issued.claimToken, claim, false, now + 6);
    if (!claimed.accepted) throw new Error(claimed.reason);
    expect(claimed.fingerprint).toBe(checked.fingerprint);

    const confirmSig = signMessage(existing, 'pair', await pairConfirmContent(issued.pairingId, claimed.claimHash));
    const done = await pairConfirm(claimed.session, issued.claimToken, code, confirmSig, now + 20);
    expect(done).toEqual({
      accepted: true,
      session: null,
      newKey: getPublicKeyHex(phone),
      event: { account: 'account-0001', fingerprint: checked.fingerprint, at: now + 20, origin: 'https://desk.example.com' },
    });
  });

  it('hands back the session with every refusal, and null once it is over', async () => {
    const { issued, claim, code } = await untilPending();
    let session: PairingSession = issued.session;

    const noToken = await pairClaim(session, '', claim, false, now + 6);
    expect(noToken).toMatchObject({ accepted: false, refusal: 'bad_token' });
    expect(noToken.session).toMatchObject({ fails: 1 });
    session = noToken.session!;

    expect(await pairClaim(session, issued.claimToken, claim, true, now + 6)).toMatchObject({
      accepted: false, refusal: 'key_registered', session,
    });
    // Whether the key is registered must be said.
    await expect(pairClaim(session, issued.claimToken, claim, undefined as unknown as boolean, now + 6))
      .rejects.toBeInstanceOf(KeystoneCoreError);

    const claimed = await pairClaim(session, issued.claimToken, claim, false, now + 6);
    if (!claimed.accepted) throw new Error(claimed.reason);
    session = claimed.session;
    expect(await pairClaim(session, issued.claimToken, claim, false, now + 7)).toMatchObject({
      accepted: false, refusal: 'conflict', session,
    });

    const content = await pairConfirmContent(issued.pairingId, claimed.claimHash);
    const confirmSig = signMessage(existing, 'pair', content);
    const wrong = await pairConfirm(session, issued.claimToken, '000000' === code ? '000001' : '000000', confirmSig, now + 8);
    expect(wrong).toMatchObject({ accepted: false, refusal: 'wrong_code' });
    session = wrong.session!;

    // Signed by the new device instead of the one that opened the pairing: the third failure.
    const byPhone = signMessage(phone, 'pair', content);
    expect(await pairConfirm(session, issued.claimToken, code, byPhone, now + 9)).toMatchObject({
      accepted: false, refusal: 'bad_confirm', session: null,
    });
    // Too late: past the pairing's 120 seconds.
    expect(await pairConfirm(session, issued.claimToken, code, confirmSig, now + 121)).toMatchObject({
      accepted: false, refusal: 'expired', session: null,
    });
  });

  it('refuses a claim signed as any other kind, or in a pairing it was not made for', async () => {
    const { issued, request, claim } = await untilPending();
    for (const kind of ['signin', 'approval', 'request'] as const) {
      const wrongKind: SignedMessage = signMessage(phone, kind, claim.content);
      expect(await ok(verifyPairClaim(wrongKind, request, now + 6)), kind).toBe(false);
      expect(await pairClaim(issued.session, issued.claimToken, wrongKind, false, now + 6)).toMatchObject({
        accepted: false, refusal: 'bad_claim',
      });
    }
    const other = await pairIssue(
      {
        service: 'Front desk', origin: 'https://desk.example.com', relay: 'wss://relay.example.com',
        account: 'account-0001', initKey: getPublicKeyHex(existing),
      },
      random(48, 0x77),
      now,
    );
    expect(await pairClaim(other.session, other.claimToken, claim, false, now + 6)).toMatchObject({
      accepted: false, refusal: 'bad_claim',
    });
  });
});

describe('a pair request in the flows that approve requests', () => {
  it('is refused: it is never shown as something to approve', async () => {
    await GUARD(file.request, file.now);
  });
});
