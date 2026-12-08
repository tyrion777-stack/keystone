// The phone's side of pairing (docs/PAIRING.md, step 3): a `ks_pair` code is checked, a claim is
// built, signed as kind 'pair' and sealed to the existing device's one-time key. Checked against
// the shared vectors (test-vectors/pairing.json) byte for byte, with the randomness they give.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexToBytes } from '@noble/hashes/utils.js';
import { getPublicKeyHex, signMessage } from './crypto';
import { parseIncomingUrl } from './links';
import {
	keyFingerprint,
	pairIssue,
	pairOpen,
	verifyPairClaim,
	verifyRequest,
	type SignedMessage
} from '../../../wasm/js/keystone-core';
import {
	pairToSend,
	parseQr,
	prepare,
	Refused,
	returnFor,
	signApproved,
	type Pending,
	type Pins,
	type Scan
} from './requests';

const file = JSON.parse(
	readFileSync(fileURLToPath(new URL('../../../test-vectors/pairing.json', import.meta.url)), 'utf8')
);

const NOW: number = file.now;
const ORIGIN = 'https://desk.example.com';
const RELAY = 'wss://relay.example.com';
const SECRET = 'ab'.repeat(32);
const EPK: string = file.keys.epk_hex;
const ESK = hexToBytes(file.keys.esk_x25519_private_hex);
const RELEASE = { localRelay: false };
const DEV = { localRelay: true };
const seed = (name: string) => hexToBytes(file.keys[`${name}_private_hex`]);
const desk = seed('service_ed25519');
const otherDesk = seed('other_ed25519');
const phone = seed('phone_ed25519');
const DESK_KEY = getPublicKeyHex(desk);
const PAIRING_ID: string = file.issue.pairing_id;
const seal = file.seals.find((s: { alg: string }) => s.alg === 'ed25519');

/** Randomness as the vectors give it: the claim's nonce first, then the seal's 44 bytes. */
function vectorRandom() {
	const draws = [new Uint8Array(16).fill(0xa7), hexToBytes(seal.random_hex)];
	const asked: number[] = [];
	return {
		asked,
		random: (n: number) => {
			asked.push(n);
			const next = draws.shift();
			if (!next || next.length !== n) throw new Error(`unexpected draw of ${n}`);
			return next;
		}
	};
}

/** A pair request as a service issues it, signed by `by`, over `relay`. */
async function pairRequest(over: { relay?: string; by?: Uint8Array; random?: number; origin?: string } = {}): Promise<SignedMessage> {
	const issued = await pairIssue(
		{ service: 'Front desk', origin: over.origin ?? ORIGIN, relay: over.relay ?? RELAY, account: 'account-0001', initKey: DESK_KEY },
		over.random === undefined ? hexToBytes(file.issue.random_hex) : new Uint8Array(48).fill(over.random),
		NOW
	);
	return signMessage(over.by ?? desk, 'request', issued.request);
}

const pairScan = (request: SignedMessage = file.request, extra: Partial<Scan> = {}): Scan =>
	({ type: 'ks_pair', request, epk: EPK, relaySecret: SECRET, ...extra }) as Scan;

/** An approve-kind request (purpose link) from the same service, for the cross checks. */
function linkRequest(by = desk): SignedMessage {
	return signMessage(by, 'request', JSON.stringify({
		kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
		nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110, relay: RELAY, channel: 'c0ffee00c0ffee00'
	}));
}

describe('parseQr: ks_pair', () => {
	const code = { type: 'ks_pair', v: 1, request: file.request, epk: EPK };

	it('reads the signed request and the one-time key; the relay secret is optional', () => {
		expect(parseQr(JSON.stringify(code))).toEqual({ type: 'ks_pair', request: file.request, epk: EPK, relaySecret: null });
		expect(parseQr(JSON.stringify({ ...code, relaySecret: SECRET }))).toMatchObject({ relaySecret: SECRET });
		// The relay's name for the phone's secret.
		expect(parseQr(JSON.stringify({ ...code, room: SECRET }))).toMatchObject({ relaySecret: SECRET });
		expect(parseQr(JSON.stringify({ ...code, room: SECRET, relaySecret: SECRET }))).toMatchObject({ relaySecret: SECRET });
	});

	it('refuses anything else around it, a bad one-time key, a bad version or a bad secret', () => {
		for (const bad of [
			{ ...code, v: 2 },
			{ ...code, v: '1' },
			{ type: 'ks_pair', request: file.request, epk: EPK },
			{ ...code, epk: EPK.toUpperCase() },
			{ ...code, epk: EPK.slice(2) },
			{ ...code, epk: EPK + '00' },
			{ ...code, epk: 42 },
			{ ...code, epk: undefined },
			{ ...code, request: 'x' },
			{ ...code, request: { ...file.request, signature: 1 } },
			{ ...code, relaySecret: 'x' },
			{ ...code, room: SECRET.toUpperCase() },
			{ ...code, room: SECRET, relaySecret: 'cd'.repeat(32) },
			// Where the claim goes comes only from inside the signed request.
			{ ...code, relay: 'wss://evil.example.net' },
			{ ...code, channel: 'attacker01' },
			{ ...code, extra: 1 }
		]) {
			expect(() => parseQr(JSON.stringify(bad)), JSON.stringify(bad).slice(0, 80)).toThrow(Refused);
		}
	});

	it('reads the same from an App Link fragment and a keystone:// link', () => {
		const b64u = (s: string) => Buffer.from(s).toString('base64url');
		const params = new URLSearchParams({ request: b64u(JSON.stringify(file.request)), epk: EPK, relaySecret: SECRET });
		for (const url of [`https://links.example.com/sign#${params}`, `keystone://sign?${params}`]) {
			expect(parseIncomingUrl(url, 'links.example.com')?.scan, url).toEqual(pairScan());
		}
		const noSecret = new URLSearchParams({ request: b64u(JSON.stringify(file.request)), epk: EPK });
		expect(parseIncomingUrl(`https://links.example.com/sign#${noSecret}`, 'links.example.com')?.scan).toEqual(pairScan(file.request, { relaySecret: null }));
		const badKey = new URLSearchParams({ request: b64u(JSON.stringify(file.request)), epk: 'zz' });
		expect(() => parseIncomingUrl(`https://links.example.com/sign#${badKey}`, 'links.example.com')).toThrow(Refused);
	});
});

describe('ks_add_device is gone', () => {
	it('is refused, with nothing to approve', () => {
		const device = { type: 'ks_add_device', challenge: 'cd'.repeat(32), origin: ORIGIN, relay: RELAY, pairingId: '3f2a9c1e-0b7d-4e55' };
		expect(() => parseQr(JSON.stringify(device))).toThrow(Refused);
		expect(() => parseQr(JSON.stringify({ ...device, relaySecret: SECRET }))).toThrow(/no longer/i);
	});
});

describe('prepare: a pair request', () => {
	it('shows the verified origin, its pairing and the expiry, unpinned the first time', async () => {
		expect(await prepare(pairScan(), {}, NOW)).toMatchObject({
			kind: 'pair', origin: ORIGIN, service: 'Front desk', serviceKey: DESK_KEY, pinnedSince: null,
			pinnedRelay: null, relayChanged: false, relay: RELAY, pairingId: PAIRING_ID, epk: EPK,
			relaySecret: SECRET, expiresAt: NOW + 120, signed: file.request
		});
	});

	it('takes the domain-separated form only, and refuses expired, tampered and foreign requests', async () => {
		await expect(prepare(pairScan(), {}, NOW + 121)).rejects.toBeInstanceOf(Refused);
		await expect(prepare(pairScan(), {}, NOW - 600)).rejects.toBeInstanceOf(Refused);
		const tampered = { ...file.request, content: file.request.content.replace(RELAY, 'wss://evil.example.net') };
		await expect(prepare(pairScan(tampered), {}, NOW)).rejects.toBeInstanceOf(Refused);
		// Every pair request the vectors call invalid, and the valid ones only if core takes them
		// with old-form signatures refused. The phone is stricter than core on one point: past
		// expires_at by its own clock it refuses, inside core's 60 s of skew, because the claim's
		// ts (its clock) would be past expires_at and the service refuses that claim.
		for (const c of file.requests) {
			const content = JSON.parse(c.signed.content ?? '{}');
			const shown = await prepare(pairScan(c.signed), {}, c.now, DEV).then(() => true, e => {
				if (!(e instanceof Refused)) throw e;
				return false;
			});
			const core = await verifyRequest(c.signed, c.now, 'reject').then(v => v.request.purpose === 'pair', () => false);
			expect(shown, c.name).toBe(core && content.purpose === 'pair' && c.now <= content.expires_at);
		}
	});

	it('needs purpose pair: a link request in a ks_pair code is refused', async () => {
		await expect(prepare(pairScan(linkRequest()), {}, NOW)).rejects.toThrow(/pair/i);
	});

	it('a pair request in a ks_request code is refused: it is never something to approve', async () => {
		await expect(prepare({ type: 'ks_request', request: file.request, relaySecret: SECRET }, {}, NOW)).rejects.toThrow(/pair/i);
	});

	it('release builds refuse a relay on this device; development builds allow it', async () => {
		const local = await pairRequest({ relay: 'ws://localhost:8765' });
		await expect(prepare(pairScan(local), {}, NOW, RELEASE)).rejects.toThrow(/relay/i);
		expect(await prepare(pairScan(local), {}, NOW, DEV)).toMatchObject({ kind: 'pair', relay: 'ws://localhost:8765' });
	});
});

describe('pins: the service key and the relay', () => {
	const pinned = (relay?: string): Pins => ({ [ORIGIN]: { serviceKey: DESK_KEY, service: 'Front desk', since: NOW - 86400, ...(relay ? { relay } : {}) } });

	it('the same key and relay: shown as known', async () => {
		expect(await prepare(pairScan(), pinned(RELAY), NOW)).toMatchObject({
			kind: 'pair', pinnedSince: NOW - 86400, pinnedRelay: RELAY, relayChanged: false
		});
	});

	it('a different key is blocked, whatever the relay', async () => {
		const other = await pairRequest({ by: otherDesk });
		expect(await prepare(pairScan(other), pinned(RELAY), NOW)).toMatchObject({ kind: 'blocked', origin: ORIGIN });
		const p = await prepare(pairScan(other), pinned(RELAY), NOW);
		await expect(signApproved(p, phone, pinned(RELAY), NOW)).rejects.toBeInstanceOf(Refused);
	});

	it('a different relay under the same key is flagged, and signs nothing without an explicit OK for it', async () => {
		const moved = await pairRequest({ relay: 'wss://relay2.example.com' });
		const pins = pinned(RELAY);
		const p = await prepare(pairScan(moved), pins, NOW);
		expect(p).toMatchObject({ kind: 'pair', relayChanged: true, pinnedRelay: RELAY, relay: 'wss://relay2.example.com' });
		await expect(signApproved(p, phone, pins, NOW)).rejects.toThrow(/relay/i);
		await expect(signApproved(p, phone, pins, NOW, DEV, { acceptRelay: RELAY })).rejects.toThrow(/relay/i);
		await expect(signApproved(p, phone, pins, NOW, DEV, { acceptRelay: 'wss://evil.example.net' })).rejects.toThrow(/relay/i);
		const a = await signApproved(p, phone, pins, NOW, DEV, { acceptRelay: 'wss://relay2.example.com' });
		expect(a.target).toMatchObject({ relay: 'wss://relay2.example.com' });
		// The new relay is remembered; the key and its date are kept.
		expect(a.pins).toEqual({ [ORIGIN]: { serviceKey: DESK_KEY, service: 'Front desk', since: NOW - 86400, relay: 'wss://relay2.example.com' } });
	});

	it('the first pairing pins both; an older pin with no relay gains it', async () => {
		const first = await signApproved(await prepare(pairScan(), {}, NOW), phone, {}, NOW);
		expect(first.pins).toEqual({ [ORIGIN]: { serviceKey: DESK_KEY, service: 'Front desk', since: NOW, relay: RELAY } });
		const older = pinned();
		const p = await prepare(pairScan(), older, NOW);
		expect(p).toMatchObject({ kind: 'pair', pinnedRelay: null, relayChanged: false });
		expect((await signApproved(p, phone, older, NOW)).pins).toEqual(pinned(RELAY));
		expect((await signApproved(await prepare(pairScan(), pinned(RELAY), NOW), phone, pinned(RELAY), NOW)).pins).toBeNull();
	});

	it('an approval pins the relay too, so a later pair request is checked against it', async () => {
		const approve = await prepare({ type: 'ks_request', request: linkRequest(), relaySecret: SECRET }, {}, NOW);
		const a = await signApproved(approve, phone, {}, NOW);
		expect(a.pins).toEqual({ [ORIGIN]: { serviceKey: DESK_KEY, service: 'Front desk', since: NOW, relay: RELAY } });
		const moved = await pairRequest({ relay: 'wss://relay2.example.com' });
		expect(await prepare(pairScan(moved), a.pins!, NOW)).toMatchObject({ relayChanged: true });
	});

	it('a pin made meanwhile is checked again when signing', async () => {
		const p = await prepare(pairScan(), {}, NOW);
		const meanwhile: Pins = { [ORIGIN]: { serviceKey: getPublicKeyHex(otherDesk), service: 'x', since: NOW } };
		await expect(signApproved(p, phone, meanwhile, NOW)).rejects.toBeInstanceOf(Refused);
		await expect(signApproved(p, phone, pinned('wss://relay2.example.com'), NOW)).rejects.toThrow(/relay/i);
	});
});

describe('pairToSend and signApproved: the claim, against the vectors', () => {
	const vector = file.claim_contents.find((c: { alg: string }) => c.alg === 'ed25519');
	const at: number = vector.ts;

	it('builds the claim content byte for byte, with a fresh 16-byte nonce', async () => {
		expect(getPublicKeyHex(phone)).toBe(vector.pubkey);
		const p = await prepare(pairScan(), {}, at);
		const { random, asked } = vectorRandom();
		expect(await pairToSend(p, getPublicKeyHex(phone), {}, at, undefined, { random })).toBe(vector.content);
		expect(asked).toEqual([16]);
	});

	it('signs it as kind pair and seals it to epk, byte for byte; the code and fingerprint match', async () => {
		const p = await prepare(pairScan(), {}, at);
		const { random, asked } = vectorRandom();
		const a = await signApproved(p, phone, {}, at, undefined, { random });
		expect(asked).toEqual([16, 44]);
		expect(a.message).toBe(seal.envelope);
		expect(a.target).toEqual({ relay: RELAY, channel: PAIRING_ID, secret: SECRET, strict: true });
		expect(a.signature).toBeNull();
		const claimVector = file.claims.find((c: { name: string }) => c.name === 'ed25519_valid');
		expect(a.pair).toEqual({ code: claimVector.code, fingerprint: claimVector.fingerprint });
		expect(a.pair!.fingerprint).toBe(await keyFingerprint(getPublicKeyHex(phone)));

		// What the existing device does with it.
		const claim = await pairOpen(a.message as string, ESK, PAIRING_ID);
		expect(claim).toEqual(seal.claim);
		expect(await verifyPairClaim(claim, file.request, at + 1)).toMatchObject({ newKey: getPublicKeyHex(phone), fingerprint: claimVector.fingerprint });
	});

	it('draws from crypto.getRandomValues by default: a fresh nonce and seal every time', async () => {
		const p = await prepare(pairScan(), {}, at);
		const one = await signApproved(p, phone, {}, at);
		const two = await signApproved(p, phone, {}, at);
		expect(one.message).not.toBe(two.message);
		const [c1, c2] = [await pairOpen(one.message as string, ESK, PAIRING_ID), await pairOpen(two.message as string, ESK, PAIRING_ID)];
		expect(JSON.parse(c1.content).nonce).not.toBe(JSON.parse(c2.content).nonce);
	});

	it('refuses randomness of the wrong length', async () => {
		const p = await prepare(pairScan(), {}, at);
		await expect(signApproved(p, phone, {}, at, undefined, { random: n => new Uint8Array(n - 1) })).rejects.toBeInstanceOf(Refused);
	});

	it('checks again when signing: expired, or a Pending edited after prepare, signs nothing', async () => {
		const p = await prepare(pairScan(), {}, at) as Extract<Pending, { kind: 'pair' }>;
		await expect(signApproved(p, phone, {}, NOW + 121)).rejects.toBeInstanceOf(Refused);
		// The one-time key is not signed (it comes from the code beside the request), so only what
		// the request signs can be checked again.
		const evil = new Uint8Array(32).fill(9);
		for (const edited of [
			{ ...p, relay: 'wss://evil.example.net' },
			{ ...p, pairingId: 'ff'.repeat(16) },
			{ ...p, origin: 'https://evil.example.net' },
			{ ...p, serviceKey: getPublicKeyHex(evil) }
		]) {
			await expect(signApproved(edited, phone, {}, at), JSON.stringify(edited).slice(0, 60)).rejects.toBeInstanceOf(Refused);
		}
	});

	it('returns to the verified origin only', async () => {
		const p = await prepare(pairScan(), {}, NOW);
		expect(returnFor(p, 'https://desk.example.com/devices')).toBe('https://desk.example.com/devices');
		expect(returnFor(p, 'https://evil.example.net/')).toBeNull();
	});
});
