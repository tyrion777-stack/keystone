/// <reference types="vite/client" />
// Adding a new device (docs/PAIRING.md), from the existing device's side: the checks.
//
// The extension is E. It signs in to the site, gets a signed pair request, shows it as a QR
// code with a one-time key, opens the sealed claim the phone sends back, and confirms with
// the code the person reads off the phone. This module holds every check on what arrives
// from outside (the site's answer to pair/init, the frame from the relay) and nothing that
// touches chrome.*: pair-flow.ts runs the flow in the background worker.
//
// keystone-core itself (WebAssembly) verifies the request, opens the envelope and checks the
// claim. What is added here is what only E can know: which site the tab is really on, which
// service key and relay this site used before, and the bounds on what is read.

import { x25519 } from '@noble/curves/ed25519';
import { bytesToHex } from '@noble/hashes/utils';
import {
  KeystoneCoreError,
  nowSeconds,
  pairOpen,
  verifyPairClaim,
  verifyRequest,
  type SignedMessage,
  type VerifiedPairClaim,
} from '../../wasm/js/keystone-core';
import { pageSignedMessage, Refused, type Pin, type Pins } from './requests';

/** What only a development build may do. */
export interface PairPolicy {
  /** Pair on http://localhost and 127.0.0.1, with a relay there. Never in the shipped build. */
  localhost: boolean;
}

export const BUILD_POLICY: PairPolicy = Object.freeze({
  localhost: import.meta.env.MODE === 'development',
});

const LOCAL_HOSTS = ['localhost', '127.0.0.1'];
const PAIRING_ID = /^[0-9a-f]{32}$/;
const HEX_32_BYTES = /^[0-9a-f]{64}$/;
const PAIR_CODE = /^[0-9]{6}$/;

/** The longest a pairing lives, in seconds (MAX_PAIR_LIFETIME_SECS in core). */
export const MAX_PAIR_LIFETIME_SECS = 120;
/** The largest envelope, in bytes (docs/PAIRING.md). */
export const MAX_ENVELOPE_BYTES = 4096;

/**
 * The origin a device may be added on, for a tab at `url`: an https origin, or in a
 * development build http on this machine. Anything else: null.
 */
export function pairingOrigin(url: unknown, policy: PairPolicy = BUILD_POLICY): string | null {
  if (typeof url !== 'string') return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.username !== '' || u.password !== '') return null;
  if (u.protocol === 'https:') return u.origin;
  if (policy.localhost && u.protocol === 'http:' && LOCAL_HOSTS.includes(u.hostname)) return u.origin;
  return null;
}

/**
 * The http(s) origin of a relay named in a signed request, where its `POST /rooms` lives:
 * wss://relay.example.com/ws -> https://relay.example.com. Core has already bounded the
 * relay's shape; a relay on this machine is refused outside a development build.
 */
export function relayOrigin(relay: string, policy: PairPolicy = BUILD_POLICY): string {
  let u: URL;
  try {
    u = new URL(relay);
  } catch {
    throw new Refused('This site’s relay address is not valid');
  }
  if (u.username !== '' || u.password !== '' || u.search !== '' || u.hash !== '') {
    throw new Refused('This site’s relay address is not valid');
  }
  const local = LOCAL_HOSTS.includes(u.hostname);
  if (local && !policy.localhost) {
    throw new Refused('This site’s relay is on this computer; only development builds use one');
  }
  if (u.protocol === 'wss:') return `https://${u.host}`;
  if (u.protocol === 'ws:' && local) return `http://${u.host}`;
  throw new Refused('This site’s relay address is not valid');
}

/** The site's answer to pair/init. */
export interface PairInit {
  pairingId: string;
  claimToken: string;
  request: SignedMessage;
}

/** The answer to pair/init, bounded: three fields of exactly the expected shape, or refused. */
export function parseInit(value: unknown): PairInit {
  const bad = new Refused('The site’s answer was not a pairing');
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw bad;
  const v = value as Record<string, unknown>;
  if (typeof v['pairing_id'] !== 'string' || !PAIRING_ID.test(v['pairing_id'])) throw bad;
  if (typeof v['claim_token'] !== 'string' || !HEX_32_BYTES.test(v['claim_token'])) throw bad;
  let request: SignedMessage;
  try {
    request = pageSignedMessage(v['request']);
  } catch {
    throw bad;
  }
  return { pairingId: v['pairing_id'], claimToken: v['claim_token'], request };
}

/** A pair request that passed every check, and how it stands against this site's pin. */
export interface PairCheck {
  origin: string;
  service: string;
  serviceKey: string;
  relay: string;
  /** Where the relay's `POST /rooms` lives. */
  relayOrigin: string;
  pairingId: string;
  expiresAt: number;
  /** When this site's key was first remembered; null the first time. */
  pinnedSince: number | null;
  /** The relay remembered for this site, if any. */
  pinnedRelay: string | null;
  /** The site names another relay than the one remembered. The person must accept it. */
  relayChanged: boolean;
}

/** The request is signed by another key than this site used before. Nothing goes on. */
export class PairBlocked extends Refused {
  constructor(
    readonly pinned: Pin,
    readonly serviceKey: string,
  ) {
    super('This site’s key changed. Someone may be pretending to be this site; no device was added.');
  }
}

/**
 * E's checks on the pair request (docs/PAIRING.md, step 1): it verifies in the
 * domain-separated form only; it is a pair request for the pairing the site answered with;
 * it is for the site the tab is really on; it has not run out; its service key is the one
 * pinned for this site (another key is PairBlocked); and its relay is compared with the
 * pinned one.
 */
export async function checkPairRequest(
  init: PairInit,
  tabOrigin: string,
  pins: Pins,
  policy: PairPolicy = BUILD_POLICY,
  now: number = nowSeconds(),
): Promise<PairCheck> {
  let verified;
  try {
    verified = await verifyRequest(init.request, now, 'reject');
  } catch (e) {
    if (e instanceof KeystoneCoreError) throw new Refused(`The site’s pairing request is not valid: ${e.message}`);
    throw e;
  }
  const r = verified.request;
  if (r.purpose !== 'pair') throw new Refused('The site answered with something other than a pairing request');
  if (r.origin !== tabOrigin) throw new Refused(`This pairing request is for ${r.origin}, not this site`);
  if (r.pairing_id !== init.pairingId || r.channel !== init.pairingId || typeof r.relay !== 'string') {
    throw new Refused('The site’s pairing request does not match its answer');
  }
  if (now > r.expires_at) throw new Refused('The pairing request has run out');
  if (r.expires_at - now > MAX_PAIR_LIFETIME_SECS + 60) throw new Refused('The pairing request lives too long');
  const relayAt = relayOrigin(r.relay, policy);

  const pinned = pins[tabOrigin];
  if (pinned && pinned.serviceKey !== verified.serviceKey) throw new PairBlocked(pinned, verified.serviceKey);
  const pinnedRelay = typeof pinned?.relay === 'string' ? pinned.relay : null;
  return {
    origin: tabOrigin,
    service: r.service,
    serviceKey: verified.serviceKey,
    relay: r.relay,
    relayOrigin: relayAt,
    pairingId: init.pairingId,
    expiresAt: r.expires_at,
    pinnedSince: pinned ? pinned.since : null,
    pinnedRelay,
    relayChanged: pinnedRelay !== null && pinnedRelay !== r.relay,
  };
}

/**
 * The pins to save once a pairing goes ahead: the site's key and relay the first time, the
 * relay alone when a pin from before relays were remembered gains one or the person accepted
 * a new one. Null when nothing changes. A changed relay is only passed here after the person
 * accepted it.
 */
export function pinAfterPair(c: PairCheck, pins: Pins, now: number): Pins | null {
  const pinned = pins[c.origin];
  if (!pinned) {
    return { ...pins, [c.origin]: { serviceKey: c.serviceKey, service: c.service, since: now, relay: c.relay } };
  }
  if (pinned.serviceKey !== c.serviceKey || pinned.relay === c.relay) return null;
  return { ...pins, [c.origin]: { ...pinned, relay: c.relay } };
}

/** A fresh one-time X25519 key pair: `esk` stays in the worker, `epk` goes in the QR code. */
export function newEphemeral(): { esk: Uint8Array; epk: string } {
  const esk = x25519.utils.randomPrivateKey();
  return { esk, epk: bytesToHex(x25519.getPublicKey(esk)) };
}

/** The X25519 public key of `esk`, as lowercase hex. */
export function ephemeralPublic(esk: Uint8Array): string {
  return bytesToHex(x25519.getPublicKey(esk));
}

/**
 * The text of the QR code: the signed request, the one-time public key and the phone's room
 * secret. Nothing else: no token, no pairing id beyond the one inside the signed request.
 */
export function pairQrText(request: SignedMessage, epk: string, relaySecret: string): string {
  if (!HEX_32_BYTES.test(epk) || !HEX_32_BYTES.test(relaySecret)) throw new Refused('Could not make the pairing code');
  const { author, content, content_hash, signature } = request;
  return JSON.stringify({
    type: 'ks_pair',
    v: 1,
    request: { author, content, content_hash, signature },
    epk,
    relaySecret,
  });
}

const ENVELOPE_FIELDS = ['ct', 'e', 'iv', 'v'];

/**
 * The frame from the relay, bounded before anything opens it: the bare envelope JSON
 * `{"v":1,"e":<32 bytes hex>,"iv":<12 bytes hex>,"ct":<hex>}`, at most 4096 bytes, exactly
 * those fields. Returns the frame as it came. Anyone can send a frame; this refuses what
 * cannot be an envelope without spending a key agreement on it.
 */
export function parseEnvelope(frame: unknown): string {
  const bad = new Refused('The answer from the phone could not be read');
  if (typeof frame !== 'string' || frame.length > MAX_ENVELOPE_BYTES) throw bad;
  if (new TextEncoder().encode(frame).length > MAX_ENVELOPE_BYTES) throw bad;
  let v: unknown;
  try {
    v = JSON.parse(frame);
  } catch {
    throw bad;
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw bad;
  const o = v as Record<string, unknown>;
  if (Object.keys(o).sort().join() !== ENVELOPE_FIELDS.join()) throw bad;
  if (o['v'] !== 1) throw bad;
  if (typeof o['e'] !== 'string' || !HEX_32_BYTES.test(o['e'])) throw bad;
  if (typeof o['iv'] !== 'string' || !/^[0-9a-f]{24}$/.test(o['iv'])) throw bad;
  if (typeof o['ct'] !== 'string' || !/^(?:[0-9a-f]{2}){17,}$/.test(o['ct'])) throw bad;
  return frame;
}

/** A claim that opened with `esk` and answers the pair request. */
export interface OpenedClaim extends VerifiedPairClaim {
  claim: SignedMessage;
}

/**
 * Open the relay's frame with `esk` and check the claim inside against the pair request, all
 * locally. What does not open or does not check is refused here and never reaches the site.
 * The code is not computed: E never has it until the person types it.
 */
export async function openEnvelope(
  frame: unknown,
  esk: Uint8Array,
  pairingId: string,
  request: SignedMessage,
  now: number = nowSeconds(),
): Promise<OpenedClaim> {
  const envelope = parseEnvelope(frame);
  try {
    const claim = await pairOpen(envelope, esk, pairingId);
    const verified = await verifyPairClaim(claim, request, now);
    return { claim, ...verified };
  } catch (e) {
    if (e instanceof KeystoneCoreError) throw new Refused('The answer from the phone could not be read');
    throw e;
  }
}

/** A code as the phone shows it: exactly six digits. */
export function isPairCode(code: unknown): code is string {
  return typeof code === 'string' && PAIR_CODE.test(code);
}
