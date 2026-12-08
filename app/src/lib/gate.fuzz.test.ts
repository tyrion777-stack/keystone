// The gate, fuzzed: seeded QR codes and links, valid, broken and hostile, go through the same
// steps as the scan screen (parse, prepare, approve, send). Whatever comes in:
//   - signMessage signs only an approval of a request that keystone-core verifies on its own,
//     with exactly the approval text core gives for it;
//   - the old signer only ever signs a sign-in challenge (lowercase hex);
//   - an answer goes only to the relay and channel inside the signed request, and nothing
//     opens a socket unless something was signed;
//   - nothing throws but a Refused.
// The PRNG is seeded and needs no dependency: a failure names its seed and case.
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { verifyRequest, KeystoneCoreError, type SignedMessage } from '../../../wasm/js/keystone-core';

vi.mock('./crypto', async importOriginal => {
	const real = await importOriginal<typeof import('./crypto')>();
	return { ...real, signMessage: vi.fn(real.signMessage), signBareChallengeLegacy: vi.fn(real.signBareChallengeLegacy) };
});

import * as crypto from './crypto';
import { parseIncomingUrl } from './links';
import { parseQr, prepare, Refused, signApproved, type Pins } from './requests';
import { sendAnswer } from './relay';

const real = await vi.importActual<typeof import('./crypto')>('./crypto');
const signSpy = vi.mocked(crypto.signMessage);
const legacySpy = vi.mocked(crypto.signBareChallengeLegacy);

const CASES = 12_000;
const SEED = 0x5eed_1337;
const HOST = 'links.example.com';
const NOW = 1_800_000_000;
const ORIGIN = 'https://desk.example.com';
const SECRET = 'ab'.repeat(32);
const service = new Uint8Array(32).fill(0x31);
const attacker = new Uint8Array(32).fill(0x66);
const person = new Uint8Array(32).fill(0x33);

/** mulberry32: small, seeded, good enough to pick test cases. */
function prng(seed: number) {
	let a = seed >>> 0;
	const next = () => {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = a;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
	const int = (n: number) => Math.floor(next() * n);
	const pick = <T,>(xs: readonly T[]): T => xs[int(xs.length)];
	return { next, int, pick, chance: (p: number) => next() < p };
}

// Sockets opened during the current case, through whatever WebSocket the code reaches for.
let opened: { url: string; sent: string[] }[] = [];
class MockSocket {
	onopen: (() => void) | null = null;
	onclose: ((e: { code: number }) => void) | null = null;
	onerror: (() => void) | null = null;
	sent: string[] = [];
	constructor(public url: string) {
		opened.push(this);
		queueMicrotask(() => this.onopen?.());
	}
	send(data: string) {
		this.sent.push(data);
		const join = this.sent.length === 1 && data.includes('"ks_join"');
		if (!join) queueMicrotask(() => this.onclose?.({ code: 1000 }));
	}
	close() {}
}

const base = {
	kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
	nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110,
	relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00'
};
const RELAYS = ['wss://relay.example.com', 'wss://relay.example.com:8443/ws', 'ws://localhost:8765', 'ws://127.0.0.1:1',
	'wss://evil.example.net', 'ws://evil.example.net', 'wss://u@relay.example.com', 'https://relay.example.com', '', 'wss://relay.example.com/'];
const CHANNELS = ['c0ffee00c0ffee00', 'attacker01', 'short', '../../admin', 'x'.repeat(129), 'Ab0_-xyz'];
const PURPOSES = ['link', 'check-in', 'sign', 'pair', 'admin', ''];
const SECRETS = [SECRET, SECRET.toUpperCase(), SECRET.slice(2), '', 'zz'.repeat(32), undefined, null];
const CHALLENGES = ['ab'.repeat(32), 'ab'.repeat(16), 'ab'.repeat(15), 'AB'.repeat(32), '{"kind":"keystone.approval"}', 'I agree to pay', '', 'a'];
const JUNK = ['', '{', '[]', 'null', '42', '"x"', '{}', '{"type":"ks_request"}', '\u0000', '%%%', '#', '?', '&&&', '=='];

function contentVariant(r: ReturnType<typeof prng>): Record<string, unknown> {
	const c: Record<string, unknown> = { ...base, nonce: r.int(16).toString(16).padStart(2, '0').repeat(16) };
	if (r.chance(0.3)) c.relay = r.pick(RELAYS);
	if (r.chance(0.2)) c.channel = r.pick(CHANNELS);
	if (r.chance(0.15)) delete c.relay;
	if (r.chance(0.15)) delete c.channel;
	if (r.chance(0.2)) c.purpose = r.pick(PURPOSES);
	if (r.chance(0.1)) c.payload = 'Pay 100 to the front desk';
	if (r.chance(0.1)) c.expires_at = NOW - 1;
	if (r.chance(0.05)) c.origin = r.pick(['https://evil.example.net', 'http://desk.example.com', 'desk.example.com']);
	if (r.chance(0.05)) c.kind = 'keystone.approval';
	if (r.chance(0.05)) c.extra = 1;
	return c;
}

function mutateString(r: ReturnType<typeof prng>, s: string): string {
	if (s.length === 0) return String.fromCharCode(r.int(128));
	const i = r.int(s.length);
	switch (r.int(4)) {
		case 0: return s.slice(0, i) + String.fromCharCode(32 + r.int(95)) + s.slice(i + 1);
		case 1: return s.slice(0, i) + s.slice(i + 1);
		case 2: return s.slice(0, i) + String.fromCharCode(r.int(0x3000)) + s.slice(i);
		default: return s.slice(0, i);
	}
}

const b64u = (s: string) => {
	const bytes = new TextEncoder().encode(s);
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

interface Case {
	text: string;
	url: boolean;
	/** The signed request inside the input, as the generator put it there; none for junk. */
	candidate?: SignedMessage;
}

function genRequest(r: ReturnType<typeof prng>, pool: SignedMessage[]): SignedMessage {
	let s = { ...r.pick(pool) };
	if (r.chance(0.35)) {
		const f = r.pick(['author', 'content', 'content_hash', 'signature'] as const);
		s = { ...s, [f]: mutateString(r, s[f]) };
	}
	if (r.chance(0.05)) s = { ...s, content: r.pick(pool).content }; // content swapped under another signature
	return s;
}

function genCase(r: ReturnType<typeof prng>, pool: SignedMessage[]): Case {
	const kind = r.int(10);
	if (kind <= 3) {
		// A QR code with a service request, and whatever an attacker adds around it.
		const candidate = genRequest(r, pool);
		const v: Record<string, unknown> = { type: 'ks_request', request: candidate, relaySecret: r.chance(0.8) ? SECRET : r.pick(SECRETS) };
		if (r.chance(0.4)) v.relay = r.pick(RELAYS);
		if (r.chance(0.4)) v.channel = r.pick(CHANNELS);
		if (r.chance(0.05)) v.type = r.pick(['ks_sign', 'ks_add_device', 'KS_REQUEST']);
		let text = JSON.stringify(v);
		if (r.chance(0.1)) text = mutateString(r, text);
		return { text, url: false, candidate };
	}
	if (kind <= 6) {
		// A link: https App Link or keystone://, signed form, perhaps bent.
		const candidate = genRequest(r, pool);
		const params = new URLSearchParams();
		params.set('request', r.chance(0.95) ? b64u(JSON.stringify(candidate)) : mutateString(r, b64u(JSON.stringify(candidate))));
		const secret = r.chance(0.8) ? SECRET : r.pick(SECRETS);
		if (typeof secret === 'string') params.set('relaySecret', secret);
		if (r.chance(0.3)) params.set('relay', r.pick(RELAYS));
		if (r.chance(0.3)) params.set('channel', r.pick(CHANNELS));
		if (r.chance(0.2)) params.set('return', r.pick(['https://desk.example.com/x', 'javascript:alert(1)', 'https://evil.example.net']));
		const head = r.pick([`https://${HOST}/sign#`, `https://${HOST}/sign#`, 'keystone://sign?', `https://${HOST}/sign?`,
			`https://evil.example.net/sign#`, `https://${HOST}:8443/sign#`, 'evil://sign?', 'https://sign/?', `http://${HOST}/sign#`]);
		let text = head + params.toString();
		if (r.chance(0.1)) text = mutateString(r, text);
		return { text, url: true, candidate };
	}
	if (kind <= 8) {
		// The older codes, as QR or keystone:// link.
		const v: Record<string, unknown> = {
			type: r.pick(['ks_sign', 'ks_add_device']),
			challenge: r.chance(0.5) ? 'cd'.repeat(16 + r.int(49)) : r.pick(CHALLENGES),
			origin: r.chance(0.8) ? ORIGIN : r.pick(['', 'x'.repeat(300), 'https://evil.example.net']),
			relay: r.chance(0.3) ? undefined : r.chance(0.6) ? RELAYS[0] : r.pick(RELAYS),
			requestId: r.chance(0.6) ? CHANNELS[0] : r.pick(CHANNELS),
			pairingId: r.chance(0.6) ? CHANNELS[0] : r.pick(CHANNELS)
		};
		if (r.chance(0.5)) v.relaySecret = r.chance(0.5) ? SECRET : r.pick(SECRETS);
		if (r.chance(0.5)) return { text: JSON.stringify(v), url: false };
		const params = new URLSearchParams();
		for (const k of ['challenge', 'origin', 'relay', 'requestId', 'relaySecret']) {
			if (typeof v[k] === 'string') params.set(k, v[k] as string);
		}
		return { text: r.pick(['keystone://sign?', `https://${HOST}/sign#`]) + params.toString(), url: true };
	}
	// Junk.
	let text = r.pick(JUNK);
	for (let n = r.int(6); n > 0; n--) text = mutateString(r, text + r.pick(JUNK));
	return { text, url: r.chance(0.5) };
}

/** What core itself says about a request, asked directly rather than through the app. */
async function verdict(candidate: SignedMessage | undefined) {
	if (!candidate) return null;
	try {
		return await verifyRequest(candidate, NOW);
	} catch (e) {
		if (e instanceof KeystoneCoreError) return null;
		throw e;
	}
}

const LOCAL = /^wss?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/;

describe('the signing gate, fuzzed', () => {
	let pool: SignedMessage[] = [];

	beforeAll(() => {
		vi.stubGlobal('WebSocket', MockSocket);
		const r = prng(SEED ^ 0xa5a5);
		// Signed by the service (most) and by an attacker key: valid signatures over every
		// variant, so the fuzz reaches the checks past the signature.
		pool = Array.from({ length: 48 }, (_, i) =>
			real.signMessage(i % 6 === 5 ? attacker : service, i % 12 === 11 ? 'approval' : 'request', JSON.stringify(contentVariant(r))));
		pool.push(real.signMessage(service, 'request', JSON.stringify(base)));
	});
	afterAll(() => vi.unstubAllGlobals());

	it(`never signs without a verified request: ${CASES} seeded cases`, async () => {
		const r = prng(SEED);
		const serviceKey = (await verifyRequest(pool[pool.length - 1], NOW)).serviceKey;
		const tally = { approvals: 0, legacy: 0, refused: 0, ignored: 0 };

		for (let i = 0; i < CASES; i++) {
			const c = genCase(r, pool);
			const pins: Pins = r.pick<Pins>([{}, {}, { [ORIGIN]: { serviceKey, service: 'Front desk', since: NOW - 1 } },
				{ [ORIGIN]: { serviceKey: 'ff'.repeat(32), service: 'x', since: NOW - 1 } }]);
			const policy = { localRelay: r.chance(0.5) };
			const where = `seed ${SEED}, case ${i}: ${c.text.slice(0, 120)}`;
			signSpy.mockClear();
			legacySpy.mockClear();
			opened = [];

			try {
				const scan = c.url ? parseIncomingUrl(c.text, HOST)?.scan : parseQr(c.text);
				if (!scan) {
					tally.ignored++;
				} else {
					const p = await prepare(scan, pins, NOW, policy);
					const answer = await signApproved(p, person, pins, NOW, policy);
					if (answer.target) await sendAnswer(answer.target, answer.message);
				}
			} catch (e) {
				if (!(e instanceof Refused)) throw new Error(`${where}: threw ${String(e)}`);
				tally.refused++;
			}

			if (signSpy.mock.calls.length > 0) {
				tally.approvals++;
				expect(signSpy.mock.calls.length, where).toBe(1);
				const [seed, kind, content] = signSpy.mock.calls[0];
				expect(seed, where).toBe(person);
				expect(kind, where).toBe('approval');
				const v = await verdict(c.candidate);
				expect(v, `${where}: signed, but core does not verify the request`).not.toBeNull();
				expect(content, where).toBe(v!.approvalContent);
				const { relay, channel, purpose } = v!.request;
				expect(relay && channel, `${where}: signed with no signed reply`).toBeTruthy();
				expect(purpose, where).not.toBe('pair');
				if (!policy.localRelay) expect(LOCAL.test(relay!), `${where}: local relay in release`).toBe(false);
				expect(opened.map(s => s.url), where).toEqual([`${relay}/${channel}`]);
				expect(JSON.parse(opened[0].sent[0]), where).toEqual({ type: 'ks_join', role: 'phone', secret: SECRET });
				expect(legacySpy, where).not.toHaveBeenCalled();
			} else if (legacySpy.mock.calls.length > 0) {
				tally.legacy++;
				expect(legacySpy.mock.calls.length, where).toBe(1);
				expect(legacySpy.mock.calls[0][1], where).toMatch(/^(?:[0-9a-f]{2}){16,64}$/);
			} else {
				expect(opened, `${where}: a socket opened with nothing signed`).toEqual([]);
			}
		}

		// The fuzz reached every outcome, so the checks above were exercised.
		expect(tally.approvals, JSON.stringify(tally)).toBeGreaterThan(CASES / 50);
		expect(tally.legacy, JSON.stringify(tally)).toBeGreaterThan(CASES / 50);
		expect(tally.refused, JSON.stringify(tally)).toBeGreaterThan(CASES / 4);
		expect(tally.ignored, JSON.stringify(tally)).toBeGreaterThan(CASES / 50);
	}, 300_000);
});
