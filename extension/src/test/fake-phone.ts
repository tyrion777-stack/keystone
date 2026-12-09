// A stand-in for the phone (the new device) in tests: what the app does with a scanned
// ks_pair code (docs/PAIRING.md, "What the app does as P"), on keystone-core's WebAssembly.
import {
  keyFingerprint,
  pairCode,
  pairContent,
  pairSeal,
  verifyRequest,
  type SignedMessage,
} from '../../../wasm/js/keystone-core';
import { getPublicKeyHex, signMessage } from '../crypto';

export interface PhoneAnswer {
  /** The frame to send on the relay: the bare envelope JSON. */
  envelope: string;
  /** Where to send it. */
  relay: string;
  pairingId: string;
  relaySecret: string;
  /** What the phone's screen shows. */
  code: string;
  fingerprint: string;
  pubkey: string;
  claim: SignedMessage;
}

const FIELDS = ['epk', 'relaySecret', 'request', 'type', 'v'];
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

/** Scan `qrText`, check it as the app does, and build this phone's sealed claim. */
export async function phoneAnswer(qrText: string, seed: Uint8Array, now?: number): Promise<PhoneAnswer> {
  const scan = JSON.parse(qrText) as Record<string, unknown>;
  if (Object.keys(scan).sort().join() !== FIELDS.join()) throw new Error('not exactly a ks_pair code');
  if (scan['type'] !== 'ks_pair' || scan['v'] !== 1) throw new Error('not a ks_pair code');
  const request = scan['request'] as SignedMessage;
  const epk = scan['epk'] as string;
  const relaySecret = scan['relaySecret'] as string;
  if (!/^[0-9a-f]{64}$/.test(epk) || !/^[0-9a-f]{64}$/.test(relaySecret)) throw new Error('bad epk or secret');

  const verified = await verifyRequest(request, now, 'reject');
  const r = verified.request;
  if (r.purpose !== 'pair' || !r.relay || !r.pairing_id || r.channel !== r.pairing_id) {
    throw new Error('not a pair request');
  }
  const pubkey = getPublicKeyHex(seed);
  const claim = signMessage(seed, 'pair', await pairContent(request, pubkey, random(16), now));
  return {
    envelope: await pairSeal(claim, epk, r.pairing_id, random(44)),
    relay: r.relay,
    pairingId: r.pairing_id,
    relaySecret,
    code: await pairCode(claim.content_hash),
    fingerprint: await keyFingerprint(pubkey),
    pubkey,
    claim,
  };
}
