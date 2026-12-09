// The existing device's checks for pairing (src/pairing.ts) against the shared vectors
// (test-vectors/pairing.json): what the extension refuses or accepts must be what core does,
// plus the checks only the extension can make (the tab's origin, the pins, the bounds).
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexToBytes } from '@noble/hashes/utils';
import { pairSeal, type SignedMessage } from '../../wasm/js/keystone-core';
import { Refused, type Pins } from './requests';
import {
  checkPairRequest,
  ephemeralPublic,
  isPairCode,
  newEphemeral,
  openEnvelope,
  pairQrText,
  pairingOrigin,
  parseEnvelope,
  parseInit,
  pinAfterPair,
  relayOrigin,
  PairBlocked,
  type PairInit,
} from './pairing';

const file = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../test-vectors/pairing.json', import.meta.url)), 'utf8'),
);

const ESK = hexToBytes(file.keys.esk_x25519_private_hex);
const ORIGIN: string = file.issue.origin;
const NOW: number = file.now;
const INIT: PairInit = {
  pairingId: file.issue.pairing_id,
  claimToken: file.issue.claim_token,
  request: file.request,
};
const SHIP = { localhost: false };
const DEV = { localhost: true };

const refused = (p: Promise<unknown>) =>
  p.then(() => false, e => {
    if (!(e instanceof Refused)) throw e;
    return true;
  });

describe('the one-time key', () => {
  it('derives the public key the vectors give for their secret key', () => {
    expect(ephemeralPublic(ESK)).toBe(file.keys.epk_hex);
  });

  it('is fresh every time, 32 bytes each way', () => {
    const a = newEphemeral();
    const b = newEphemeral();
    expect(a.esk).toHaveLength(32);
    expect(a.epk).toMatch(/^[0-9a-f]{64}$/);
    expect(a.epk).toBe(ephemeralPublic(a.esk));
    expect(a.epk).not.toBe(b.epk);
  });
});

describe('the envelope from the relay', () => {
  it('agrees with core on every envelope vector, and opens to the very claim', async () => {
    expect(file.envelopes.length).toBeGreaterThanOrEqual(35);
    for (const c of file.envelopes) {
      const open = openEnvelope(c.envelope, ESK, c.pairing_id, file.request, NOW);
      if (c.valid) {
        expect((await open).claim, c.name).toEqual(c.claim);
      } else {
        expect(await refused(open), c.name).toBe(true);
      }
    }
  });

  it('bounds the frame before any key agreement: 4096 bytes, exactly v, e, iv, ct', () => {
    const good = file.envelopes.find((c: { name: string }) => c.name === 'ed25519_valid').envelope as string;
    const o = JSON.parse(good);
    expect(parseEnvelope(good)).toBe(good);
    const bad: unknown[] = [
      undefined, null, 42, o, [good], '', 'null', '[]', '{}',
      JSON.stringify({ ...o, v: 2 }),
      JSON.stringify({ ...o, v: '1' }),
      JSON.stringify({ ...o, extra: 1 }),
      JSON.stringify({ type: 'ks_claim', envelope: o }),
      JSON.stringify({ v: 1, e: o.e, iv: o.iv }),
      JSON.stringify({ ...o, e: o.e.toUpperCase() }),
      JSON.stringify({ ...o, e: o.e.slice(2) }),
      JSON.stringify({ ...o, iv: o.iv + '00' }),
      JSON.stringify({ ...o, ct: o.ct.slice(1) }),
      JSON.stringify({ ...o, ct: '00'.repeat(16) }),
      JSON.stringify({ ...o, ct: 7 }),
      good + ' '.repeat(4097 - good.length),
      JSON.stringify({ ...o, ct: 'é'.repeat(2048) }),
    ];
    for (const frame of bad) {
      expect(() => parseEnvelope(frame), String(frame).slice(0, 60)).toThrow(Refused);
    }
    expect(parseEnvelope(good + ' '.repeat(4096 - good.length))).toHaveLength(4096);
  });

  it('accepts or refuses every claim vector as core does, and never yields the code', async () => {
    expect(file.claims.length).toBeGreaterThanOrEqual(77);
    let valid = 0;
    for (const c of file.claims) {
      let envelope: string;
      try {
        envelope = await pairSeal(c.claim as SignedMessage, file.keys.epk_hex, INIT.pairingId, new Uint8Array(44).fill(7));
      } catch {
        // Too long or too malformed to seal at all: it could never arrive.
        expect(c.valid, c.name).toBe(false);
        continue;
      }
      const open = openEnvelope(envelope, ESK, INIT.pairingId, file.request, c.now);
      if (!c.valid) {
        expect(await refused(open), c.name).toBe(true);
        continue;
      }
      valid++;
      const opened = await open;
      expect(opened.newKey, c.name).toBe(c.new_key);
      expect(opened.claimHash, c.name).toBe(c.claim_hash);
      expect(opened.fingerprint, c.name).toBe(c.fingerprint);
      expect(opened, c.name).not.toHaveProperty('code');
      expect(JSON.stringify(opened), c.name).not.toContain(`"${c.code}"`);
    }
    expect(valid).toBeGreaterThanOrEqual(2);
  });

  it('does not open with another one-time key or for another pairing', async () => {
    const good = file.envelopes.find((c: { name: string }) => c.name === 'ed25519_valid');
    const other = hexToBytes(file.keys.other_x25519_private_hex);
    expect(await refused(openEnvelope(good.envelope, other, good.pairing_id, file.request, NOW))).toBe(true);
    expect(await refused(openEnvelope(good.envelope, ESK, 'ff'.repeat(16), file.request, NOW))).toBe(true);
  });
});

describe('the site’s answer to pair/init', () => {
  const wire = { pairing_id: INIT.pairingId, claim_token: INIT.claimToken, request: file.request };

  it('takes exactly a pairing id, a token and a signed request', () => {
    expect(parseInit(wire)).toEqual(INIT);
  });

  it('refuses anything else', () => {
    const bad: unknown[] = [
      null, 'x', [wire], {},
      { ...wire, pairing_id: INIT.pairingId.toUpperCase() },
      { ...wire, pairing_id: INIT.pairingId.slice(2) },
      { ...wire, pairing_id: 7 },
      { ...wire, claim_token: INIT.claimToken.slice(2) },
      { ...wire, claim_token: undefined },
      { ...wire, request: JSON.stringify(file.request) },
      { ...wire, request: { ...file.request, signature: 5 } },
      { ...wire, request: { ...file.request, content: 'x'.repeat(8193) } },
    ];
    for (const v of bad) expect(() => parseInit(v), JSON.stringify(v)?.slice(0, 60)).toThrow(Refused);
  });
});

describe('the pair request (E’s checks)', () => {
  it('passes the issued request for the tab’s own origin, the first time', async () => {
    const c = await checkPairRequest(INIT, ORIGIN, {}, SHIP, NOW);
    expect(c).toEqual({
      origin: ORIGIN,
      service: file.issue.service,
      serviceKey: file.request.author,
      relay: file.issue.relay,
      relayOrigin: 'https://relay.example.com',
      pairingId: INIT.pairingId,
      expiresAt: NOW + file.issue.lifetime_secs,
      pinnedSince: null,
      pinnedRelay: null,
      relayChanged: false,
    });
  });

  it('refuses it on any other site’s tab', async () => {
    for (const tab of ['https://other.example.com', 'https://desk.example.com.evil.example', 'http://desk.example.com']) {
      expect(await refused(checkPairRequest(INIT, tab, {}, SHIP, NOW)), tab).toBe(true);
    }
  });

  it('refuses every request core refuses, and every request that is not this pairing', async () => {
    expect(file.requests.length).toBeGreaterThanOrEqual(25);
    let passed = 0;
    for (const c of file.requests) {
      const content = JSON.parse(c.signed.content);
      const init = { ...INIT, request: c.signed as SignedMessage };
      // Core gives a verifier 60 s of clock skew past expires_at; E takes none, as the phone
      // takes none: a pairing past its time cannot be claimed anyway.
      const mine =
        c.valid && content.purpose === 'pair' && content.pairing_id === INIT.pairingId &&
        content.origin === ORIGIN && c.now <= content.expires_at;
      const check = checkPairRequest(init, ORIGIN, {}, DEV, c.now);
      if (mine) {
        await check;
        passed++;
      } else {
        expect(await refused(check), c.name).toBe(true);
      }
    }
    expect(passed).toBeGreaterThanOrEqual(1);
  });

  it('refuses a request whose pairing is not the one the site answered with', async () => {
    const init = { ...INIT, pairingId: 'ab'.repeat(16) };
    expect(await refused(checkPairRequest(init, ORIGIN, {}, SHIP, NOW))).toBe(true);
  });

  it('refuses a request that has run out', async () => {
    const end = NOW + file.issue.lifetime_secs;
    await checkPairRequest(INIT, ORIGIN, {}, SHIP, end);
    expect(await refused(checkPairRequest(INIT, ORIGIN, {}, SHIP, end + 1))).toBe(true);
  });

  it('blocks a different service key than the one pinned', async () => {
    const pins: Pins = { [ORIGIN]: { serviceKey: 'cd'.repeat(32), service: 'Front desk', since: 5, relay: file.issue.relay } };
    const check = checkPairRequest(INIT, ORIGIN, pins, SHIP, NOW);
    await expect(check).rejects.toBeInstanceOf(PairBlocked);
    await expect(check).rejects.toMatchObject({ serviceKey: file.request.author, pinned: pins[ORIGIN] });
  });

  it('passes the pinned key with the pinned relay', async () => {
    const pins: Pins = { [ORIGIN]: { serviceKey: file.request.author, service: 'Front desk', since: 5, relay: file.issue.relay } };
    const c = await checkPairRequest(INIT, ORIGIN, pins, SHIP, NOW);
    expect(c).toMatchObject({ pinnedSince: 5, pinnedRelay: file.issue.relay, relayChanged: false });
    expect(pinAfterPair(c, pins, 9)).toBeNull();
  });

  it('flags another relay under the pinned key, and pins it only when told to', async () => {
    const pins: Pins = { [ORIGIN]: { serviceKey: file.request.author, service: 'Front desk', since: 5, relay: 'wss://old-relay.example.com' } };
    const c = await checkPairRequest(INIT, ORIGIN, pins, SHIP, NOW);
    expect(c).toMatchObject({ pinnedRelay: 'wss://old-relay.example.com', relayChanged: true });
    // Called only once the person accepted: the relay changes, the key and its date do not.
    expect(pinAfterPair(c, pins, 9)).toEqual({ [ORIGIN]: { ...pins[ORIGIN], relay: file.issue.relay } });
  });

  it('pins key and relay on first use, and gives an older pin its relay', async () => {
    const first = await checkPairRequest(INIT, ORIGIN, {}, SHIP, NOW);
    expect(pinAfterPair(first, {}, 9)).toEqual({
      [ORIGIN]: { serviceKey: file.request.author, service: file.issue.service, since: 9, relay: file.issue.relay },
    });
    const old: Pins = { [ORIGIN]: { serviceKey: file.request.author, service: 'Front desk', since: 5 } };
    const c = await checkPairRequest(INIT, ORIGIN, old, SHIP, NOW);
    expect(c.relayChanged).toBe(false);
    expect(pinAfterPair(c, old, 9)).toEqual({ [ORIGIN]: { ...old[ORIGIN], relay: file.issue.relay } });
  });
});

describe('where a device may be added, and where the relay is', () => {
  it('https sites only; this machine only in a development build', () => {
    expect(pairingOrigin('https://desk.example.com/account?x=1', SHIP)).toBe('https://desk.example.com');
    for (const url of [
      'http://desk.example.com/', 'http://localhost:8080/', 'http://127.0.0.1/', 'chrome://extensions',
      'chrome-extension://abc/popup.html', 'file:///home/x', 'about:blank', 'https://user:pw@desk.example.com/', '', undefined, 7,
    ]) {
      expect(pairingOrigin(url, SHIP), String(url)).toBeNull();
    }
    expect(pairingOrigin('http://localhost:8080/x', DEV)).toBe('http://localhost:8080');
    expect(pairingOrigin('http://127.0.0.1:9/', DEV)).toBe('http://127.0.0.1:9');
    expect(pairingOrigin('http://desk.example.com/', DEV)).toBeNull();
  });

  it('turns the signed relay into the origin of its POST /rooms', () => {
    expect(relayOrigin('wss://relay.example.com', SHIP)).toBe('https://relay.example.com');
    expect(relayOrigin('wss://relay.example.com:8443/ws', SHIP)).toBe('https://relay.example.com:8443');
    expect(relayOrigin('ws://localhost:4500/ws', DEV)).toBe('http://localhost:4500');
    expect(relayOrigin('ws://127.0.0.1:4500/ws', DEV)).toBe('http://127.0.0.1:4500');
    for (const relay of [
      'ws://localhost:4500/ws', 'wss://localhost/ws', 'ws://127.0.0.1:4500',
      'ws://relay.example.com/ws', 'https://relay.example.com', 'wss://u:p@relay.example.com', 'wss://relay.example.com/ws?x=1', 'relay',
    ]) {
      expect(() => relayOrigin(relay, SHIP), relay).toThrow(Refused);
    }
    expect(() => relayOrigin('ws://relay.example.com/ws', DEV)).toThrow(Refused);
  });
});

describe('the QR code’s text', () => {
  it('is exactly type, v, request, epk and relaySecret', () => {
    const text = pairQrText(file.request, file.keys.epk_hex, 'ab'.repeat(32));
    expect(JSON.parse(text)).toEqual({
      type: 'ks_pair', v: 1, request: file.request, epk: file.keys.epk_hex, relaySecret: 'ab'.repeat(32),
    });
    expect(Object.keys(JSON.parse(text))).toEqual(['type', 'v', 'request', 'epk', 'relaySecret']);
    expect(text).not.toContain(file.issue.claim_token);
    expect(text).not.toContain(file.keys.esk_x25519_private_hex);
  });

  it('carries nothing a caller slipped into the request object', () => {
    const text = pairQrText({ ...file.request, claim_token: 'x' } as SignedMessage, file.keys.epk_hex, 'ab'.repeat(32));
    expect(text).not.toContain('claim_token');
  });

  it('is not made from a malformed key or secret', () => {
    expect(() => pairQrText(file.request, 'AB'.repeat(32), 'ab'.repeat(32))).toThrow(Refused);
    expect(() => pairQrText(file.request, file.keys.epk_hex, 'ab'.repeat(16))).toThrow(Refused);
  });
});

describe('the code the person types', () => {
  it('is exactly six digits', () => {
    for (const c of file.codes) expect(isPairCode(c.code), c.code).toBe(true);
    for (const bad of ['', '12345', '1234567', '12345a', ' 123456', '１２３４５６', 123456, null]) {
      expect(isPairCode(bad), String(bad)).toBe(false);
    }
  });
});
