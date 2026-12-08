// What a scanned QR code or a keystone:// link may ask the app to sign, checked before anything
// is shown. Service requests are checked by keystone-core itself, compiled to WebAssembly.
//
// A phone cannot see which site made a QR code, so trust comes from two things:
//   - the request is signed by the service (core/src/request.rs), and
//   - the key that signs for an origin is the one pinned the first time the person approved a
//     request from it. A different key later is blocked, with nothing to approve.
//
// Older codes (ks_sign, ks_add_device) carry a bare challenge and an origin nobody signed. They
// still work, but only for a sign-in challenge (lowercase hex), so they can never get an
// approval or any other structured message signed, and the screen says the origin is unproven.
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
}

export type Pins = Record<string, Pin>;

/**
 * What a code or link says, checked for shape only. A service request carries no relay or
 * channel of its own: those come from inside the signature once core has checked it.
 */
export type Scan =
	| { type: 'ks_request'; request: SignedMessage; relaySecret: string }
	| { type: 'ks_sign'; challenge: string; origin: string; relay: string | null; requestId: string | null; relaySecret: string | null }
	| { type: 'ks_add_device'; challenge: string; origin: string; relay: string; pairingId: string; relaySecret: string | null };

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
	| { kind: 'legacy-sign'; claimedOrigin: string; challenge: string; relay: string | null; requestId: string | null; relaySecret: string | null }
	| { kind: 'add-device'; claimedOrigin: string; challenge: string; relay: string; pairingId: string; relaySecret: string | null };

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
 * request's JSON, with `relaySecret`; any `relay` or `channel` beside it is ignored. With
 * `signedOnly` (the https App Link) nothing else is taken; otherwise (keystone://sign during
 * release N) the older challenge form is read too. Returns null when there is neither.
 */
export function parseLinkParams(params: URLSearchParams, signedOnly: boolean): Scan | null {
	const request = params.get('request');
	if (request !== null) {
		if (request.length > 16384) throw new Refused('Not a Keystone request');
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
		case 'ks_add_device':
			return {
				type: 'ks_add_device',
				challenge: challenge(v.challenge),
				origin: claimedOrigin(v.origin),
				relay: relayOrRefuse(v.relay),
				pairingId: channel(v.pairingId, 'pairing id'),
				relaySecret: relaySecret(v.relaySecret, false)
			};
		default:
			throw new Refused('Not a Keystone request');
	}
}

/**
 * The purpose a request claims, read without trusting it, only to say why it was refused.
 * Never used to decide anything.
 */
function claimedPurpose(signed: SignedMessage): unknown {
	try {
		return (JSON.parse(signed.content) as Record<string, unknown>)?.purpose;
	} catch {
		return undefined;
	}
}

// TODO(1.1b): pairing (purpose 'pair', signed as kind 'pair') arrives with 1.1's core. Until
// then it is refused, before and after core's check.
const NO_PAIRING = 'Pairing a device is not supported by this version of Keystone yet; nothing was signed';

/** Check a scan and decide what to show. Service requests go through keystone-core. */
export async function prepare(scan: Scan, pins: Pins, now?: number, policy: Policy = BUILD_POLICY): Promise<Pending> {
	if (scan.type === 'ks_sign') {
		return { kind: 'legacy-sign', claimedOrigin: scan.origin, challenge: scan.challenge, relay: scan.relay, requestId: scan.requestId, relaySecret: scan.relaySecret };
	}
	if (scan.type === 'ks_add_device') {
		return { kind: 'add-device', claimedOrigin: scan.origin, challenge: scan.challenge, relay: scan.relay, pairingId: scan.pairingId, relaySecret: scan.relaySecret };
	}

	let verified;
	try {
		verified = await verifyRequest(scan.request, now);
	} catch (e) {
		if (e instanceof KeystoneCoreError) {
			if (claimedPurpose(scan.request) === 'pair') throw new Refused(NO_PAIRING);
			throw new Refused(`Request not valid: ${e.message}`);
		}
		throw e;
	}
	const r = verified.request;
	if (r.purpose === 'pair') throw new Refused(NO_PAIRING);
	if (!PURPOSES.includes(r.purpose)) throw new Refused('Keystone does not know what this request is for');
	if (typeof r.relay !== 'string' || typeof r.channel !== 'string') {
		throw new Refused('This request does not say where to send the answer');
	}
	if (!policy.localRelay && LOCAL_RELAY.test(r.relay)) {
		throw new Refused('This request’s relay is on this device; only development builds use one');
	}
	const pinned = pins[r.origin];
	if (pinned && pinned.serviceKey !== verified.serviceKey) {
		return { kind: 'blocked', origin: r.origin, service: r.service, serviceKey: verified.serviceKey, pinned };
	}
	return {
		kind: 'approve',
		origin: r.origin,
		service: r.service,
		purpose: r.purpose,
		payload: r.payload ?? null,
		serviceKey: verified.serviceKey,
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
	if (p.kind === 'legacy-sign' || p.kind === 'add-device') {
		if (!isSignInChallenge(p.challenge)) throw new Refused('Keystone signs sign-in challenges only');
		return { kind: null, content: p.challenge };
	}
	if (p.kind === 'blocked') throw new Refused('This service’s key changed; nothing was signed');
	const again = await prepare({ type: 'ks_request', request: p.signed, relaySecret: p.relaySecret }, pins, now, policy);
	if (again.kind !== 'approve' || again.origin !== p.origin || again.relay !== p.relay || again.channel !== p.channel) {
		throw new Refused('This service’s key changed; nothing was signed');
	}
	const content = (await verifyRequest(p.signed, now)).approvalContent;
	if (content === null) throw new Refused(NO_PAIRING);
	return { kind: 'approval', content };
}

/** Remember an origin's key the first time the person approves one of its requests. */
export function pinAfterApproval(p: Pending, pins: Pins, now: number): Pins | null {
	if (p.kind !== 'approve' || pins[p.origin]) return null;
	return { ...pins, [p.origin]: { serviceKey: p.serviceKey, service: p.service, since: now } };
}

/** What signApproved() produced: the message to send, where to, and pins to save. */
export interface Answer {
	/** Where the answer goes; null for an older code with no relay (copied by hand). */
	target: RelayTarget | null;
	message: object;
	/** Older codes only: the bare signature, to show for copying when there is no relay. */
	signature: string | null;
	/** The pins to save, when this approval pinned a new origin; otherwise null. */
	pins: Pins | null;
}

/**
 * The one place the app signs, once the person has approved what `prepare` showed. Everything
 * is checked again here (contentToSign), so a stale or edited Pending signs nothing. An
 * approval goes only to the relay and channel inside the signed request.
 */
export async function signApproved(p: Pending, seed: Uint8Array, pins: Pins, now?: number, policy: Policy = BUILD_POLICY): Promise<Answer> {
	const toSign = await contentToSign(p, pins, now, policy);
	if (p.kind === 'approve') {
		if (toSign.kind !== 'approval') throw new Refused('Nothing was signed');
		const approval = signMessage(seed, 'approval', toSign.content);
		return {
			target: { relay: p.relay, channel: p.channel, secret: p.relaySecret },
			message: { type: 'ks_approval', approval },
			signature: null,
			pins: pinAfterApproval(p, pins, now ?? Math.floor(Date.now() / 1000))
		};
	}
	if (p.kind === 'blocked' || toSign.kind !== null) throw new Refused('Nothing was signed');
	// An older code: its bare challenge, in the old form the issuing service verifies.
	const signature = signBareChallengeLegacy(seed, toSign.content);
	const id = p.kind === 'add-device' ? p.pairingId : p.requestId;
	return {
		target: p.relay && id ? { relay: p.relay, channel: id, secret: p.relaySecret } : null,
		message: { signature, pubkey: getPublicKeyHex(seed) },
		signature,
		pins: null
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
	if (p.kind === 'approve') return safeReturn(raw, p.origin);
	if (p.kind === 'legacy-sign' || p.kind === 'add-device') return safeReturnLegacy(raw, p.claimedOrigin);
	return null;
}
