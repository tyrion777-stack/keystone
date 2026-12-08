import { describe, expect, it } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { signMessage } from './crypto';
import { verifyApproval } from '../../../wasm/js/keystone-core';
import {
	contentToSign,
	parseQr,
	pinAfterApproval,
	prepare,
	Refused,
	returnFor,
	safeReturn,
	safeReturnLegacy,
	signApproved,
	type Pins,
	type Scan
} from './requests';

const ORIGIN = 'https://desk.example.com';
const NOW = 1_800_000_000;
const RELAY = 'wss://relay.example.com';
const CHANNEL = 'c0ffee00c0ffee00';
const SECRET = 'ab'.repeat(32);
const RELEASE = { localRelay: false };
const DEV = { localRelay: true };
const service = new Uint8Array(32).fill(0x31);
const otherService = new Uint8Array(32).fill(0x32);
const person = new Uint8Array(32).fill(0x33);
const keyOf = (seed: Uint8Array) => bytesToHex(ed25519.getPublicKey(seed));

function request(over: Record<string, unknown> = {}, seed = service) {
	return signMessage(seed, 'request', JSON.stringify({
		kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
		nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110, relay: RELAY, channel: CHANNEL, ...over
	}));
}

/** A signed request with no reply fields: one from before they existed. */
function bareRequest(over: Record<string, unknown> = {}) {
	return signMessage(service, 'request', JSON.stringify({
		kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
		nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110, ...over
	}));
}

const scan = (req = request()): Scan => ({ type: 'ks_request', request: req, relaySecret: SECRET });
const qr = (v: unknown) => JSON.stringify(v);

describe('parseQr', () => {
	it('reads a signed service request and its relay secret, and nothing from outside the signature', () => {
		const req = request();
		expect(parseQr(qr({ type: 'ks_request', request: req, relaySecret: SECRET }))).toEqual(scan(req));
		expect(parseQr(qr({ type: 'ks_request', request: req, relaySecret: SECRET, relay: 'wss://evil.example.net', channel: 'attacker01' })))
			.toEqual(scan(req));
	});

	it('needs a relay secret, 64 lowercase hex, on a service request', () => {
		const req = request();
		for (const relaySecret of [undefined, null, '', SECRET.toUpperCase(), SECRET.slice(1), SECRET + '0', 42]) {
			expect(() => parseQr(qr({ type: 'ks_request', request: req, relaySecret })), String(relaySecret)).toThrow(Refused);
		}
	});

	it('takes old codes only with a sign-in challenge, so they can never sign a structured message', () => {
		const ok = { type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN, relay: RELAY, requestId: '3f2a9c1e-0b7d-4e55-9a7c-2d1f0e8b6a44' };
		expect(parseQr(qr(ok))).toMatchObject({ type: 'ks_sign', challenge: 'ab'.repeat(32), relaySecret: null });
		expect(parseQr(qr({ ...ok, relaySecret: SECRET }))).toMatchObject({ relaySecret: SECRET });
		expect(() => parseQr(qr({ ...ok, relaySecret: 'x' }))).toThrow(Refused);
		expect(parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN }))).toMatchObject({ relay: null, requestId: null });
		for (const c of ['{"kind":"keystone.approval"}', 'I agree to pay', 'AB'.repeat(32), '', 42]) {
			expect(() => parseQr(qr({ ...ok, challenge: c })), String(c)).toThrow(Refused);
		}
		const device = { type: 'ks_add_device', challenge: 'cd'.repeat(32), origin: ORIGIN, relay: RELAY, pairingId: '3f2a9c1e-0b7d-4e55' };
		expect(parseQr(qr(device))).toMatchObject({ type: 'ks_add_device', relaySecret: null });
		expect(parseQr(qr({ ...device, relaySecret: SECRET }))).toMatchObject({ relaySecret: SECRET });
		expect(() => parseQr(qr({ ...device, challenge: '{"kind":"keystone.approval"}' }))).toThrow(Refused);
	});

	it('refuses odd fields and anything else', () => {
		const base = { type: 'ks_request', request: request(), relaySecret: SECRET };
		for (const bad of [
			{ ...base, request: 'x' },
			{ ...base, request: { ...request(), signature: 1 } },
			{ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN, relay: 'ws://relay.example.com', requestId: CHANNEL },
			{ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN, relay: RELAY, requestId: '../../admin' },
			{ type: 'ks_unknown' },
			null
		]) {
			expect(() => parseQr(qr(bad)), JSON.stringify(bad)?.slice(0, 60)).toThrow(Refused);
		}
		for (const text of ['not json', '42', 'x'.repeat(20000)]) {
			expect(() => parseQr(text)).toThrow(Refused);
		}
	});
});

describe('prepare', () => {
	it('shows a verified request, unpinned the first time, with the relay and channel it signed', async () => {
		expect(await prepare(scan(), {}, NOW)).toMatchObject({
			kind: 'approve', origin: ORIGIN, service: 'Front desk', purpose: 'link', serviceKey: keyOf(service), pinnedSince: null,
			relay: RELAY, channel: CHANNEL, relaySecret: SECRET, expiresAt: NOW + 110
		});
	});

	it('refuses a request that does not sign where its answer goes', async () => {
		await expect(prepare(scan(bareRequest()), {}, NOW)).rejects.toThrow(/where/i);
	});

	it('refuses invalid, expired and tampered requests', async () => {
		await expect(prepare(scan(), {}, NOW + 1000)).rejects.toBeInstanceOf(Refused);
		const tampered = { ...request(), content: request({ purpose: 'check-in' }).content };
		await expect(prepare(scan(tampered), {}, NOW)).rejects.toBeInstanceOf(Refused);
		await expect(prepare(scan(signMessage(service, 'request', '{"kind":"keystone.approval"}')), {}, NOW)).rejects.toBeInstanceOf(Refused);
	});

	it('refuses pairing for now, saying so', async () => {
		// TODO(1.1b): pairing arrives with 1.1's core; until then there is nothing to approve.
		await expect(prepare(scan(request({ purpose: 'pair' })), {}, NOW)).rejects.toThrow(/pair/i);
	});

	it('release builds refuse a signed relay on localhost; development builds allow it', async () => {
		for (const relay of ['ws://localhost:8765', 'ws://127.0.0.1:8765/ws', 'wss://localhost:8765']) {
			const s = scan(request({ relay }));
			await expect(prepare(s, {}, NOW, RELEASE), relay).rejects.toThrow(/relay/i);
			expect(await prepare(s, {}, NOW, DEV), relay).toMatchObject({ kind: 'approve', relay });
		}
		expect(await prepare(scan(), {}, NOW, RELEASE)).toMatchObject({ kind: 'approve', relay: RELAY });
	});

	it('blocks an origin whose key changed', async () => {
		const pins: Pins = { [ORIGIN]: { serviceKey: keyOf(service), service: 'Front desk', since: NOW - 86400 } };
		expect(await prepare(scan(request({ purpose: 'check-in' })), pins, NOW)).toMatchObject({ kind: 'approve', pinnedSince: NOW - 86400 });
		expect(await prepare(scan(request({}, otherService)), pins, NOW)).toMatchObject({ kind: 'blocked', pinned: pins[ORIGIN] });
	});

	it('labels old codes by the origin they claim', async () => {
		const s = parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN }));
		expect(await prepare(s, {}, NOW)).toMatchObject({ kind: 'legacy-sign', claimedOrigin: ORIGIN, relaySecret: null });
	});
});

describe('contentToSign and pinning', () => {
	it('signs an approval the service accepts, and pins on the first approval only', async () => {
		const issued = request();
		const p = await prepare(scan(issued), {}, NOW);
		const toSign = await contentToSign(p, {}, NOW);
		expect(toSign.kind).toBe('approval');
		const approval = signMessage(person, 'approval', toSign.content);
		expect(await verifyApproval(approval, issued, NOW, 'reject')).toMatchObject({ person: keyOf(person), purpose: 'link', form: 'domain' });
		const pins = pinAfterApproval(p, {}, NOW);
		expect(pins).toEqual({ [ORIGIN]: { serviceKey: keyOf(service), service: 'Front desk', since: NOW } });
		expect(pinAfterApproval(p, pins!, NOW)).toBeNull();
	});

	it('checks again when signing: expired, or pinned to another key meanwhile, signs nothing', async () => {
		const p = await prepare(scan(), {}, NOW);
		await expect(contentToSign(p, {}, NOW + 1000)).rejects.toBeInstanceOf(Refused);
		const meanwhile: Pins = { [ORIGIN]: { serviceKey: keyOf(otherService), service: 'x', since: NOW } };
		await expect(contentToSign(p, meanwhile, NOW)).rejects.toBeInstanceOf(Refused);
	});

	it('signs only the challenge for old codes', async () => {
		const p = await prepare(parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN })), {}, NOW);
		expect(await contentToSign(p, {}, NOW)).toEqual({ kind: null, content: 'ab'.repeat(32) });
	});
});

describe('signApproved, the one place that signs', () => {
	it('signs an approval and addresses it to the signed relay and channel, with the secret', async () => {
		const issued = request();
		const p = await prepare(scan(issued), {}, NOW);
		const a = await signApproved(p, person, {}, NOW);
		expect(a.target).toEqual({ relay: RELAY, channel: CHANNEL, secret: SECRET });
		const message = a.message as { type: string; approval: Parameters<typeof verifyApproval>[0] };
		expect(message.type).toBe('ks_approval');
		expect(await verifyApproval(message.approval, issued, NOW, 'reject')).toMatchObject({ person: keyOf(person) });
		expect(a.pins).toEqual({ [ORIGIN]: { serviceKey: keyOf(service), service: 'Front desk', since: NOW } });
		expect(a.signature).toBeNull();
	});

	it('signs nothing for a blocked origin', async () => {
		const pins: Pins = { [ORIGIN]: { serviceKey: keyOf(otherService), service: 'x', since: NOW } };
		const p = await prepare(scan(), pins, NOW);
		await expect(signApproved(p, person, pins, NOW)).rejects.toBeInstanceOf(Refused);
	});

	it('answers an old code in the old form, to the relay it names, with its secret if it had one', async () => {
		const p = await prepare(parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN, relay: RELAY, requestId: CHANNEL, relaySecret: SECRET })), {}, NOW);
		const a = await signApproved(p, person, {}, NOW);
		expect(a.target).toEqual({ relay: RELAY, channel: CHANNEL, secret: SECRET });
		expect(a.message).toEqual({ signature: a.signature, pubkey: keyOf(person) });
		const noRelay = await signApproved(await prepare(parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: ORIGIN })), {}, NOW), person, {}, NOW);
		expect(noRelay.target).toBeNull();
		expect(noRelay.signature).toMatch(/^[0-9a-f]{128}$/);
	});
});

describe('H2: a relay or channel from outside the signature cannot redirect an answer', () => {
	it('sends only where the service signed, whatever the code says around it', async () => {
		const issued = request();
		const evil = qr({ type: 'ks_request', request: issued, relaySecret: SECRET, relay: 'wss://evil.example.net', channel: 'attacker01' });
		const a = await signApproved(await prepare(parseQr(evil), {}, NOW), person, {}, NOW);
		expect(a.target).toEqual({ relay: RELAY, channel: CHANNEL, secret: SECRET });
	});

	it('an attacker who re-wraps a request with no reply fields gets nothing signed', async () => {
		const evil = qr({ type: 'ks_request', request: bareRequest(), relaySecret: SECRET, relay: 'wss://evil.example.net', channel: 'attacker01' });
		await expect(prepare(parseQr(evil), {}, NOW)).rejects.toBeInstanceOf(Refused);
	});

	it('a relay edited inside the signed request breaks the signature', async () => {
		const issued = request();
		const content = issued.content.replace(RELAY, 'wss://evil.example.net');
		await expect(prepare(scan({ ...issued, content }), {}, NOW)).rejects.toBeInstanceOf(Refused);
	});
});

describe('safeReturn: where Done may send the person', () => {
	const table: [unknown, string | null][] = [
		['https://desk.example.com/done', 'https://desk.example.com/done'],
		['https://desk.example.com', 'https://desk.example.com/'],
		['https://desk.example.com:443/x?y=1#z', 'https://desk.example.com/x?y=1#z'],
		['HTTPS://DESK.EXAMPLE.COM/x', 'https://desk.example.com/x'],
		['http://desk.example.com/done', null],
		['https://evil.example.net/', null],
		['https://desk.example.com.evil.example.net/', null],
		['https://evil.desk.example.com/', null],
		['https://user@desk.example.com/', null],
		['https://user:pw@desk.example.com/', null],
		['https://desk.example.com:8443/', null],
		['javascript:alert(1)', null],
		['intent://desk.example.com/#Intent;scheme=https;end', null],
		['keystone://sign?x', null],
		['data:text/html,hi', null],
		['//desk.example.com/x', null],
		['/done', null],
		['', null],
		[null, null],
		[undefined, null],
		[42, null],
		['https://desk.example.com/' + 'a'.repeat(3000), null]
	];
	it.each(table)('%s → %s', (raw, want) => {
		expect(safeReturn(raw, ORIGIN)).toBe(want);
	});

	it('needs the verified origin itself to be https', () => {
		expect(safeReturn('https://desk.example.com/', 'http://desk.example.com')).toBeNull();
		expect(safeReturn('https://desk.example.com/', 'not an origin')).toBeNull();
	});

	it('older codes: https, and the host must be the one the code claims', () => {
		expect(safeReturnLegacy('https://desk.example.com/x', ORIGIN)).toBe('https://desk.example.com/x');
		expect(safeReturnLegacy('https://desk.example.com/x', 'desk.example.com')).toBe('https://desk.example.com/x');
		expect(safeReturnLegacy('https://evil.example.net/x', ORIGIN)).toBeNull();
		expect(safeReturnLegacy('http://desk.example.com/x', ORIGIN)).toBeNull();
		expect(safeReturnLegacy('https://user@desk.example.com/x', ORIGIN)).toBeNull();
		expect(safeReturnLegacy('javascript:alert(1)', ORIGIN)).toBeNull();
	});

	it('uses the verified origin for a request and the claimed one for an old code', async () => {
		const p = await prepare(scan(), {}, NOW);
		expect(returnFor(p, 'https://desk.example.com/done')).toBe('https://desk.example.com/done');
		expect(returnFor(p, 'https://evil.example.net/done')).toBeNull();
		const old = await prepare(parseQr(qr({ type: 'ks_sign', challenge: 'ab'.repeat(32), origin: 'https://other.example.com' })), {}, NOW);
		expect(returnFor(old, 'https://other.example.com/x')).toBe('https://other.example.com/x');
		expect(returnFor(old, 'https://desk.example.com/x')).toBeNull();
		expect(returnFor(p, null)).toBeNull();
	});
});
