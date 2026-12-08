// What a scanned QR code or a keystone:// link may ask the app to sign, checked before anything
// is shown. Service requests are checked by keystone-core itself, compiled to WebAssembly.
//
// A phone cannot see which site made a QR code, so trust comes from two things:
//   - the request is signed by the service (core/src/request.rs), and
//   - the key that signs for an origin is the one pinned the first time the person approved a
//     request from it. A different key later is blocked, with nothing to approve.
//
// The older ks_sign code carries a bare challenge and an origin nobody signed. It still works,
// but only for a sign-in challenge (lowercase hex), so it can never get an approval or any other
// structured message signed, and the screen says the origin is unproven. The older ks_add_device
// code, in which a photo of the QR code was enough to add a key, is refused (docs/PAIRING.md).
//
// Pairing this phone to an account (docs/PAIRING.md, step 3) comes as a `ks_pair` code: a pair
// request the service signed, and the existing device's one-time key `epk`. The phone checks the
// request with old-form signatures refused, and its service key and relay against the pins; then
// it signs a claim as kind 'pair', seals it to `epk` and sends it on the signed relay and channel.
// It shows the 6-digit code made from the claim; the person types it on the other device.
//
// An approval is signed as kind 'approval', so it cannot be passed off as any other kind of
// message. The older codes are still signed in the old form, with no kind, because the
// services that issue them verify exactly that.
//
// Where an approval goes comes only from inside the signed request: its `relay` and `channel`.
// A relay or channel anywhere else in a code or link is ignored, and a request that does not
// sign them is refused (H2). The one value taken from outside the signature is `relaySecret`,
// which only opens the room the signed relay and channel already name (see relay.ts).
//
// signApproved() is the only place that signs, and this the only module that imports a signer.
// Screens call it; they never sign themselves (src/lib/signer-imports.test.ts holds this).

import { signBareChallengeLegacy, signMessage, getPublicKeyHex } from './crypto';
import type { RelayTarget } from './relay';
import {
	KeystoneCoreError,
	keyFingerprint,
	pairCode,
	pairContent,
	pairSeal,
	verifyRequest,
	type Purpose,
	type SignedMessage
} from '../../../wasm/js/keystone-core';

export type { SignedMessage };

/** The service key remembered for an origin, from the first request approved from it. */
export interface Pin {
	serviceKey: string;
	service: string;
	since: number;
	/**
	 * The relay remembered for the origin: from the first request approved or pairing made, and
	 * changed only when the person accepts a new one for a pairing. Absent in pins made before
	 * relays were remembered; the next pairing fills it in.
	 */
	relay?: string;
}

export type Pins = Record<string, Pin>;

/**
 * What a code or link says, checked for shape only. A service request carries no relay or
 * channel of its own: those come from inside the signature once core has checked it.
 */
export type Scan =
	| { type: 'ks_request'; request: SignedMessage; relaySecret: string }
	| { type: 'ks_sign'; challenge: string; origin: string; relay: string | null; requestId: string | null; relaySecret: string | null }
	| { type: 'ks_pair'; request: SignedMessage; epk: string; relaySecret: string | null };

export type Pending =
	| {
			kind: 'approve';
			origin: string;
			service: string;
			purpose: Exclude<Purpose, 'pair'>;
			payload: string | null;
			serviceKey: string;
			/** When this origin's key was first remembered; null the first time. */
			pinnedSince: number | null;
			/** Unix seconds after which the request is no longer valid. */
			expiresAt: number;
			signed: SignedMessage;
			/** From inside the signed request. */
			relay: string;
			/** From inside the signed request. */
			channel: string;
			relaySecret: string;
	  }
	| { kind: 'blocked'; origin: string; service: string; serviceKey: string; pinned: Pin }
	| {
			kind: 'pair';
			origin: string;
			service: string;
			serviceKey: string;
			/** When this origin's key was first remembered; null the first time. */
			pinnedSince: number | null;
			/** The relay remembered for this origin, if any. */
			pinnedRelay: string | null;
			/** A relay is remembered and this request names another: the person must accept it. */
			relayChanged: boolean;
			/** Unix seconds after which the request is no longer valid. */
			expiresAt: number;
			signed: SignedMessage;
			/** From inside the signed request. */
			relay: string;
			/** From inside the signed request: also the channel on the relay. */
			pairingId: string;
			/** The existing device's one-time X25519 key, from the code. */
			epk: string;
			relaySecret: string | null;
	  }
	| { kind: 'legacy-sign'; claimedOrigin: string; challenge: string; relay: string | null; requestId: string | null; relaySecret: string | null };

export class Refused extends Error {}

/**
 * What this build allows beyond core. Core accepts a signed relay on ws://localhost or
 * 127.0.0.1 for development; a release build of the app refuses it.
 */
export interface Policy {
	localRelay: boolean;
}

export const BUILD_POLICY: Policy = { localRelay: import.meta.env.DEV === true };

const LOCAL_RELAY = /^wss?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?(?:\/|$)/;

const MAX_FIELD = 8192;
const SIGN_IN_CHALLENGE = /^(?:[0-9a-f]{2}){16,64}$/;
const CHANNEL = /^[A-Za-z0-9_-]{8,128}$/;
const MAX_CLAIMED_ORIGIN = 256;
const RELAY_SECRET = /^[0-9a-f]{64}$/;
const EPK = /^[0-9a-f]{64}$/;
const PAIR_FIELDS: readonly string[] = ['type', 'v', 'request', 'epk', 'room', 'relaySecret'];
const NO_ADD_DEVICE = 'This older kind of code to add a device is no longer accepted: it was not safe. Nothing was signed.';
const PAIR_IN_REQUEST = 'This pairing request came without its pairing code; nothing was signed';
const MAX_RETURN = 2048;
const PURPOSES: readonly string[] = ['link', 'check-in', 'sign'];

export function isSignInChallenge(c: unknown): c is string {
	return typeof c === 'string' && SIGN_IN_CHALLENGE.test(c);
}

/** wss://, or ws:// to localhost for development. */
export function isRelayUrl(relay: unknown): relay is string {
	if (typeof relay !== 'string' || relay.length > 512) return false;
	try {
		const u = new URL(relay);
		return u.protocol === 'wss:' || (u.protocol === 'ws:' && u.hostname === 'localhost');
	} catch {
		return false;
	}
}

function signedMessage(value: unknown): SignedMessage {
	if (typeof value !== 'object' || value === null) throw new Refused('Not a signed request');
	const v = value as Record<string, unknown>;
	for (const f of ['author', 'content', 'content_hash', 'signature']) {
		if (typeof v[f] !== 'string' || (v[f] as string).length > MAX_FIELD) {
			throw new Refused('Not a signed request');
		}
	}
	return {
		author: v.author as string,
		content: v.content as string,
		content_hash: v.content_hash as string,
		signature: v.signature as string
	};
}

function channel(value: unknown, what: string): string {
	if (typeof value !== 'string' || !CHANNEL.test(value)) throw new Refused(`Bad ${what}`);
	return value;
}

function claimedOrigin(value: unknown): string {
	if (typeof value !== 'string' || value.length === 0 || value.length > MAX_CLAIMED_ORIGIN) {
		throw new Refused('Not a Keystone request');
	}
	return value;
}

function challenge(value: unknown): string {
	if (!isSignInChallenge(value)) throw new Refused('Keystone signs sign-in challenges only');
	return value;
}

function relayOrRefuse(value: unknown): string {
	if (!isRelayUrl(value)) throw new Refused('Bad relay address');
	return value;
}

/** The phone's room secret on the relay: required on a service request, optional on old codes. */
function relaySecret(value: unknown, required: boolean): string | null {
	if (value === undefined || value === null) {
		if (required) throw new Refused('This code has no relay secret');
		return null;
	}
	if (typeof value !== 'string' || !RELAY_SECRET.test(value)) throw new Refused('Bad relay secret');
	return value;
}

/**
 * The phone's room secret on a pairing code: `relaySecret`, or `room` as the relay calls it.
 * Optional; both given must agree.
 */
function pairSecret(v: Record<string, unknown>): string | null {
	const a = relaySecret(v.relaySecret, false);
	const b = relaySecret(v.room, false);
	if (a !== null && b !== null && a !== b) throw new Refused('Bad relay secret');
	return a ?? b;
}

function epk(value: unknown): string {
	if (typeof value !== 'string' || !EPK.test(value)) throw new Refused('Bad pairing code');
	return value;
}

function decodeRequest(b64url: string): unknown {
	try {
		const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
		return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(b64), c => c.charCodeAt(0))));
	} catch {
		throw new Refused('Not a Keystone request');
	}
}

/** What a QR code says, checked for shape. Throws Refused. */
export function parseQr(text: string): Scan {
	if (text.length > 16384) throw new Refused('Not a Keystone request');
	let v: Record<string, unknown>;
	try {
		v = JSON.parse(text);
	} catch {
		throw new Refused('Not a Keystone request');
	}
	if (typeof v !== 'object' || v === null) throw new Refused('Not a Keystone request');
	return parseFields(v);
}

/**
 * What a link's parameters say. A service request travels as `request`, base64url of the signed
 * request's JSON, with `relaySecret`; any `relay` or `channel` beside it is ignored. With `epk`
 * beside it, it is a pairing code (ks_pair), whose relay secret is optional. With
 * `signedOnly` (the https App Link) nothing else is taken; otherwise (keystone://sign during
 * release N) the older challenge form is read too. Returns null when there is neither.
 */
export function parseLinkParams(params: URLSearchParams, signedOnly: boolean): Scan | null {
	const request = params.get('request');
	if (request !== null) {
		if (request.length > 16384) throw new Refused('Not a Keystone request');
		if (params.has('epk')) {
			return parseFields({ type: 'ks_pair', v: 1, request: decodeRequest(request), epk: params.get('epk'),
				relaySecret: params.get('relaySecret') ?? undefined, room: params.get('room') ?? undefined });
		}
		return parseFields({ type: 'ks_request', request: decodeRequest(request), relaySecret: params.get('relaySecret') });
	}
	if (signedOnly || params.get('challenge') === null) return null;
	return parseFields({
		type: 'ks_sign',
		challenge: params.get('challenge'),
		origin: params.get('origin'),
		relay: params.get('relay'),
		requestId: params.get('requestId'),
		relaySecret: params.get('relaySecret')
	});
}

function parseFields(v: Record<string, unknown>): Scan {
	switch (v.type) {
		case 'ks_request':
			// Never v.relay or v.channel: where the answer goes is read from inside the signature.
			return {
				type: 'ks_request',
				request: signedMessage(v.request),
				relaySecret: relaySecret(v.relaySecret, true) as string
			};
		case 'ks_sign': {
			const hasRelay = v.relay !== undefined && v.relay !== null;
			return {
				type: 'ks_sign',
				challenge: challenge(v.challenge),
				origin: claimedOrigin(v.origin),
				relay: hasRelay ? relayOrRefuse(v.relay) : null,
				requestId: hasRelay ? channel(v.requestId, 'request id') : null,
				relaySecret: relaySecret(v.relaySecret, false)
			};
		}
		case 'ks_pair':
			// Exactly these fields: where the claim goes is read from inside the signature.
			if (v.v !== 1 || Object.keys(v).some(k => !PAIR_FIELDS.includes(k))) throw new Refused('Bad pairing code');
			return { type: 'ks_pair', request: signedMessage(v.request), epk: epk(v.epk), relaySecret: pairSecret(v) };
		case 'ks_add_device':
			throw new Refused(NO_ADD_DEVICE);
		default:
			throw new Refused('Not a Keystone request');
	}
}

/** Unix seconds now, unless a test gives the time. */
function nowOr(now: number | undefined): number {
	return now ?? Math.floor(Date.now() / 1000);
}

async function verified(request: SignedMessage, now: number | undefined, legacy: 'accept' | 'reject') {
	try {
		return await verifyRequest(request, now, legacy);
	} catch (e) {
		if (e instanceof KeystoneCoreError) throw new Refused(`Request not valid: ${e.message}`);
		throw e;
	}
}

function refuseLocalRelay(relay: string, policy: Policy) {
	if (!policy.localRelay && LOCAL_RELAY.test(relay)) {
		throw new Refused('This request’s relay is on this device; only development builds use one');
	}
}

/** A pairing code: the request checked with old-form signatures refused, then the pins. */
async function preparePair(scan: Extract<Scan, { type: 'ks_pair' }>, pins: Pins, now: number | undefined, policy: Policy): Promise<Pending> {
	const v = await verified(scan.request, now, 'reject');
	const r = v.request;
	if (r.purpose !== 'pair') throw new Refused('This code asks for something other than pairing; nothing was signed');
	if (typeof r.relay !== 'string' || typeof r.pairing_id !== 'string' || r.channel !== r.pairing_id) {
		throw new Refused('This pairing request does not say where to send the answer');
	}
	if (nowOr(now) > r.expires_at) throw new Refused('This pairing request has expired');
	refuseLocalRelay(r.relay, policy);
	const pinned = pins[r.origin];
	if (pinned && pinned.serviceKey !== v.serviceKey) {
		return { kind: 'blocked', origin: r.origin, service: r.service, serviceKey: v.serviceKey, pinned };
	}
	const pinnedRelay = typeof pinned?.relay === 'string' ? pinned.relay : null;
	return {
		kind: 'pair',
		origin: r.origin,
		service: r.service,
		serviceKey: v.serviceKey,
		pinnedSince: pinned ? pinned.since : null,
		pinnedRelay,
		relayChanged: pinnedRelay !== null && pinnedRelay !== r.relay,
		expiresAt: r.expires_at,
		signed: scan.request,
		relay: r.relay,
		pairingId: r.pairing_id,
		epk: scan.epk,
		relaySecret: scan.relaySecret
	};
}

/** Check a scan and decide what to show. Service requests go through keystone-core. */
export async function prepare(scan: Scan, pins: Pins, now?: number, policy: Policy = BUILD_POLICY): Promise<Pending> {
	if (scan.type === 'ks_sign') {
		return { kind: 'legacy-sign', claimedOrigin: scan.origin, challenge: scan.challenge, relay: scan.relay, requestId: scan.requestId, relaySecret: scan.relaySecret };
	}
	if (scan.type === 'ks_pair') return preparePair(scan, pins, now, policy);

	const v = await verified(scan.request, now, 'accept');
	const r = v.request;
	// A pair request is never something to approve: it comes only in a ks_pair code.
	if (r.purpose === 'pair') throw new Refused(PAIR_IN_REQUEST);
	if (!PURPOSES.includes(r.purpose)) throw new Refused('Keystone does not know what this request is for');
	if (typeof r.relay !== 'string' || typeof r.channel !== 'string') {
		throw new Refused('This request does not say where to send the answer');
	}
	refuseLocalRelay(r.relay, policy);
	const pinned = pins[r.origin];
	if (pinned && pinned.serviceKey !== v.serviceKey) {
		return { kind: 'blocked', origin: r.origin, service: r.service, serviceKey: v.serviceKey, pinned };
	}
	return {
		kind: 'approve',
		origin: r.origin,
		service: r.service,
		purpose: r.purpose,
		payload: r.payload ?? null,
		serviceKey: v.serviceKey,
		pinnedSince: pinned ? pinned.since : null,
		expiresAt: r.expires_at,
		signed: scan.request,
		relay: r.relay,
		channel: r.channel,
		relaySecret: scan.relaySecret
	};
}

/**
 * What to sign. `kind: 'approval'`: sign `content` as an approval. `kind: null`: an old code,
 * whose bare challenge is signed in the old form, with no kind.
 */
export type ToSign = { kind: 'approval'; content: string } | { kind: null; content: string };

/**
 * The text to sign once the person approves, and the kind to sign it as. An approval is
 * checked again here: the request may have expired, or its origin been pinned to another key,
 * while the screen was open.
 */
export async function contentToSign(p: Pending, pins: Pins, now?: number, policy: Policy = BUILD_POLICY): Promise<ToSign> {
	if (p.kind === 'pair') throw new Refused(PAIR_IN_REQUEST);
	if (p.kind === 'legacy-sign') {
		if (!isSignInChallenge(p.challenge)) throw new Refused('Keystone signs sign-in challenges only');
		return { kind: null, content: p.challenge };
	}
	if (p.kind === 'blocked') throw new Refused('This service’s key changed; nothing was signed');
	const again = await prepare({ type: 'ks_request', request: p.signed, relaySecret: p.relaySecret }, pins, now, policy);
	if (again.kind !== 'approve' || again.origin !== p.origin || again.relay !== p.relay || again.channel !== p.channel) {
		throw new Refused('This service’s key changed; nothing was signed');
	}
	const content = (await verifyRequest(p.signed, now)).approvalContent;
	if (content === null) throw new Refused(PAIR_IN_REQUEST);
	return { kind: 'approval', content };
}

/** Remember an origin's key the first time the person approves one of its requests. */
export function pinAfterApproval(p: Pending, pins: Pins, now: number): Pins | null {
	if (p.kind !== 'approve' || pins[p.origin]) return null;
	return { ...pins, [p.origin]: { serviceKey: p.serviceKey, service: p.service, since: now, relay: p.relay } };
}

/**
 * After a pairing: pin the key and relay the first time, fill in a relay an older pin lacks, or
 * remember the new relay the person accepted. Null when nothing changes.
 */
function pinAfterPair(p: Extract<Pending, { kind: 'pair' }>, pins: Pins, now: number): Pins | null {
	const pinned = pins[p.origin];
	if (!pinned) return { ...pins, [p.origin]: { serviceKey: p.serviceKey, service: p.service, since: now, relay: p.relay } };
	if (pinned.relay === p.relay) return null;
	return { ...pins, [p.origin]: { ...pinned, relay: p.relay } };
}

/** For a pairing: the person's OK for a changed relay, and (for tests) where randomness comes from. */
export interface PairOptions {
	/** The relay the person explicitly accepted in place of the pinned one. */
	acceptRelay?: string;
	/** `n` random bytes. Defaults to crypto.getRandomValues; tests give the vectors' bytes. */
	random?: (n: number) => Uint8Array;
}

function draw(opts: PairOptions, n: number): Uint8Array {
	const bytes = opts.random ? opts.random(n) : crypto.getRandomValues(new Uint8Array(n));
	if (!(bytes instanceof Uint8Array) || bytes.length !== n) throw new Refused('Nothing was signed: no randomness');
	return bytes;
}

/**
 * The claim to sign, as kind 'pair', once the person approves a pairing: checked again here
 * (expired, pinned to another key, or a relay changed without the person's OK signs nothing),
 * then built by keystone-core with a fresh 16-byte nonce. `pubkey` is this phone's key, wire form.
 */
export async function pairToSend(p: Pending, pubkey: string, pins: Pins, now?: number, policy: Policy = BUILD_POLICY, opts: PairOptions = {}): Promise<string> {
	if (p.kind !== 'pair') throw new Refused('Nothing was signed');
	const again = await prepare({ type: 'ks_pair', request: p.signed, epk: p.epk, relaySecret: p.relaySecret }, pins, now, policy);
	if (again.kind !== 'pair' || again.origin !== p.origin || again.serviceKey !== p.serviceKey || again.relay !== p.relay || again.pairingId !== p.pairingId) {
		throw new Refused('This service’s key changed; nothing was signed');
	}
	if (again.relayChanged && opts.acceptRelay !== again.relay) {
		throw new Refused('This service now uses another relay; accept it first. Nothing was signed.');
	}
	const t = nowOr(now);
	try {
		return await pairContent(p.signed, pubkey, draw(opts, 16), t);
	} catch (e) {
		if (e instanceof KeystoneCoreError) throw new Refused(`Request not valid: ${e.message}`);
		throw e;
	}
}

/** What signApproved() produced: the message to send, where to, and pins to save. */
export interface Answer {
	/** Where the answer goes; null for an older code with no relay (copied by hand). */
	target: RelayTarget | null;
	/** An object is sent as its JSON; a string (a pairing's sealed envelope) as it is. */
	message: object | string;
	/** Older codes only: the bare signature, to show for copying when there is no relay. */
	signature: string | null;
	/** The pins to save, when this approval pinned a new origin; otherwise null. */
	pins: Pins | null;
	/** A pairing only: the code to show, and this phone's own key fingerprint. */
	pair: { code: string; fingerprint: string } | null;
}

/**
 * The one place the app signs, once the person has approved what `prepare` showed. Everything
 * is checked again here (contentToSign), so a stale or edited Pending signs nothing. An
 * approval goes only to the relay and channel inside the signed request.
 */
export async function signApproved(p: Pending, seed: Uint8Array, pins: Pins, now?: number, policy: Policy = BUILD_POLICY, opts: PairOptions = {}): Promise<Answer> {
	if (p.kind === 'pair') {
		// A pairing: the claim, signed as kind 'pair', sealed to the existing device's one-time
		// key with 44 fresh random bytes. Only the sealed envelope leaves the phone.
		const pubkey = getPublicKeyHex(seed);
		const content = await pairToSend(p, pubkey, pins, now, policy, opts);
		const claim = signMessage(seed, 'pair', content);
		try {
			const envelope = await pairSeal(claim, p.epk, p.pairingId, draw(opts, 44));
			return {
				target: { relay: p.relay, channel: p.pairingId, secret: p.relaySecret, strict: true },
				message: envelope,
				signature: null,
				pins: pinAfterPair(p, pins, nowOr(now)),
				pair: { code: await pairCode(claim.content_hash), fingerprint: await keyFingerprint(pubkey) }
			};
		} catch (e) {
			if (e instanceof KeystoneCoreError) throw new Refused(`Could not seal the claim: ${e.message}`);
			throw e;
		}
	}
	const toSign = await contentToSign(p, pins, now, policy);
	if (p.kind === 'approve') {
		if (toSign.kind !== 'approval') throw new Refused('Nothing was signed');
		const approval = signMessage(seed, 'approval', toSign.content);
		return {
			target: { relay: p.relay, channel: p.channel, secret: p.relaySecret },
			message: { type: 'ks_approval', approval },
			signature: null,
			pins: pinAfterApproval(p, pins, nowOr(now)),
			pair: null
		};
	}
	if (p.kind === 'blocked' || toSign.kind !== null) throw new Refused('Nothing was signed');
	// An older code: its bare challenge, in the old form the issuing service verifies.
	const signature = signBareChallengeLegacy(seed, toSign.content);
	if (p.kind !== 'legacy-sign') throw new Refused('Nothing was signed');
	return {
		target: p.relay && p.requestId ? { relay: p.relay, channel: p.requestId, secret: p.relaySecret } : null,
		message: { signature, pubkey: getPublicKeyHex(seed) },
		signature,
		pins: null,
		pair: null
	};
}

function parsedUrl(raw: unknown): URL | null {
	if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_RETURN) return null;
	try {
		return new URL(raw);
	} catch {
		return null;
	}
}

/**
 * Where Done may send the person after approving a verified request: `raw` only if it is an
 * https URL with no user info whose origin is exactly the request's verified origin.
 * Anything else gives null, and Done goes home.
 */
export function safeReturn(raw: unknown, origin: string): string | null {
	const u = parsedUrl(raw);
	const o = parsedUrl(origin);
	if (!u || !o || u.protocol !== 'https:' || o.protocol !== 'https:') return null;
	if (u.username !== '' || u.password !== '') return null;
	return u.origin === o.origin ? u.href : null;
}

/**
 * The same for an older code, whose origin nobody signed: https, no user info, and the host
 * the code claims (an origin, or a bare host).
 */
export function safeReturnLegacy(raw: unknown, claimedOrigin: string): string | null {
	const u = parsedUrl(raw);
	if (!u || u.protocol !== 'https:' || u.username !== '' || u.password !== '') return null;
	const claimed = parsedUrl(claimedOrigin) ?? parsedUrl(`https://${claimedOrigin}`);
	if (!claimed || claimed.host === '' || (claimed.protocol !== 'https:' && claimed.protocol !== 'http:')) return null;
	return u.host === claimed.host ? u.href : null;
}

/** The return address for what is on screen, or null. */
export function returnFor(p: Pending, raw: unknown): string | null {
	if (p.kind === 'approve' || p.kind === 'pair') return safeReturn(raw, p.origin);
	if (p.kind === 'legacy-sign') return safeReturnLegacy(raw, p.claimedOrigin);
	return null;
}
