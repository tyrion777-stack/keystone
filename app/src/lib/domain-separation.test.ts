// Domain separation, in the app: what it signs matches the shared vectors byte for byte,
// and keystone-core (as WebAssembly) gives the same answers here as it does in Rust.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { signBareChallengeLegacy, signMessage } from './crypto';
import { contentToSign, parseQr, prepare, Refused } from './requests';
import {
	KeystoneCoreError,
	SIGNATURE_KINDS,
	signingPreimage,
	verifyApproval,
	verifyAs,
	verifyRequest,
	verifySignIn,
	type Legacy,
	type SignatureKind,
	type SignedMessage,
} from '../../../wasm/js/keystone-core';

function vectors(name: string) {
	const path = fileURLToPath(new URL(`../../../test-vectors/${name}`, import.meta.url));
	return JSON.parse(readFileSync(path, 'utf8'));
}

const ok = (p: Promise<unknown>) => p.then(() => true, e => {
	if (!(e instanceof KeystoneCoreError)) throw e;
	return false;
});

const domain = vectors('domain_separation.json');
const BOTH: Legacy[] = ['accept', 'reject'];
const ORIGIN = 'https://desk.example.com';
const NOW = 1_800_000_000;

interface Message {
	name: string;
	alg: 'ed25519' | 'p256';
	signed_as: SignatureKind | 'legacy' | null;
	valid_as: Record<Legacy, SignatureKind[]>;
	message: SignedMessage;
}

/** The rule written out in JavaScript, for Ed25519: no WebAssembly involved. */
function verifyInJs(m: SignedMessage, kind: SignatureKind, legacy: Legacy): boolean {
	const hashHex = bytesToHex(blake3(new TextEncoder().encode(m.content)));
	if (hashHex !== m.content_hash) return false;
	const check = (bytes: Uint8Array) => {
		try {
			return ed25519.verify(hexToBytes(m.signature), bytes, hexToBytes(m.author));
		} catch {
			return false;
		}
	};
	if (check(signingPreimage(kind, hashHex))) return true;
	return legacy === 'accept' && check(new TextEncoder().encode(hashHex));
}

describe('signingPreimage', () => {
	it('lists the kinds core lists', () => {
		expect([...SIGNATURE_KINDS]).toEqual(domain.kinds);
	});

	it('builds the preimage byte for byte as the vectors have it', () => {
		expect(domain.preimages.length).toBeGreaterThanOrEqual(11);
		for (const p of domain.preimages) {
			const hashHex = bytesToHex(blake3(new TextEncoder().encode(p.content)));
			expect(hashHex, p.kind).toBe(p.content_hash);
			const preimage = signingPreimage(p.kind, hashHex);
			expect(bytesToHex(preimage), p.kind).toBe(p.preimage_hex);
			expect(bytesToHex(blake3(preimage)), p.kind).toBe(p.passkey_challenge_hex);
		}
	});

	it('has a zero byte between the kind and the hash', () => {
		const preimage = signingPreimage('file-offer', 'ab'.repeat(32));
		expect(preimage.length).toBe('keystone/v1/file-offer'.length + 1 + 64);
		expect(preimage['keystone/v1/file-offer'.length]).toBe(0);
		expect(new TextDecoder().decode(preimage.slice(0, 22))).toBe('keystone/v1/file-offer');
	});

	it('refuses a kind outside the list, and anything that is not a content hash', () => {
		for (const kind of ['', 'generic', 'SIGNIN', 'signin\u0000', 'sign-in', undefined, null, 7]) {
			expect(() => signingPreimage(kind as SignatureKind, 'ab'.repeat(32)), String(kind)).toThrow(KeystoneCoreError);
		}
		for (const hash of ['', 'ab'.repeat(31), 'ab'.repeat(33), 'AB'.repeat(32), 'zz'.repeat(32), 'front desk', undefined]) {
			expect(() => signingPreimage('signin', hash as string), String(hash)).toThrow(KeystoneCoreError);
		}
	});
});

describe('signMessage', () => {
	const seed = hexToBytes(domain.keys.ed25519_private_hex);

	it('matches the vector signature for every kind, byte for byte', () => {
		const cases = (domain.messages as Message[]).filter(m => m.alg === 'ed25519' && SIGNATURE_KINDS.includes(m.signed_as as SignatureKind));
		expect(cases.length).toBe(8);
		for (const c of cases) {
			expect(signMessage(seed, c.signed_as as SignatureKind, c.message.content), c.name).toEqual(c.message);
		}
	});

	it('no longer signs the old form, which only signBareChallengeLegacy still makes', () => {
		const legacy = (domain.messages as Message[]).find(m => m.name === 'ed25519_legacy')!;
		expect(signBareChallengeLegacy(seed, legacy.message.content)).toBe(legacy.message.signature);
		for (const kind of SIGNATURE_KINDS) {
			expect(signMessage(seed, kind, legacy.message.content).signature).not.toBe(legacy.message.signature);
		}
	});
});

describe('a signature made for one kind', () => {
	it('fails as every other kind: core (WebAssembly) on every vector message', async () => {
		const messages = domain.messages as Message[];
		expect(messages.length).toBeGreaterThanOrEqual(43);
		let checked = 0;
		for (const m of messages) {
			for (const legacy of BOTH) {
				for (const kind of SIGNATURE_KINDS) {
					const expected = m.valid_as[legacy].includes(kind);
					const form = await verifyAs(m.message, kind, legacy).catch(e => {
						if (!(e instanceof KeystoneCoreError)) throw e;
						return null;
					});
					expect(form !== null, `${m.name} as ${kind} with ${legacy}`).toBe(expected);
					if (form !== null) expect(form, m.name).toBe(m.signed_as === 'legacy' ? 'legacy' : 'domain');
					checked++;
				}
			}
		}
		expect(checked).toBe(messages.length * 16);
	});

	it('fails as every other kind: the rule in plain JavaScript, on every Ed25519 vector message', () => {
		const messages = (domain.messages as Message[]).filter(m => m.alg === 'ed25519');
		expect(messages.length).toBeGreaterThanOrEqual(21);
		for (const m of messages) {
			for (const legacy of BOTH) {
				for (const kind of SIGNATURE_KINDS) {
					expect(verifyInJs(m.message, kind, legacy), `${m.name} as ${kind} with ${legacy}`).toBe(m.valid_as[legacy].includes(kind));
				}
			}
		}
	});

	it('8 × 8, signed here: valid only where the two kinds are the same', async () => {
		const seed = new Uint8Array(32).fill(0x24);
		for (const signedAs of SIGNATURE_KINDS) {
			const signed = signMessage(seed, signedAs, 'front desk check-in: ticket 0002');
			for (const kind of SIGNATURE_KINDS) {
				for (const legacy of BOTH) {
					expect(await ok(verifyAs(signed, kind, legacy)), `${signedAs} as ${kind} with ${legacy}`).toBe(signedAs === kind);
				}
			}
		}
	});
});

describe('the legacy setting', () => {
	it('agrees with core on every domain-separated sign-in vector, both ways', async () => {
		const { cases } = vectors('sign_in_domain.json');
		expect(cases.length).toBeGreaterThanOrEqual(22);
		for (const c of cases) {
			// Every case here is version 1 content, which has no time. Since version 2 it is taken
			// only with 'accept', so `valid_reject` no longer describes 'reject': nothing here
			// passes it. What 'reject' takes is in sign_in_v2.json.
			expect(await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge, NOW, 'accept')), c.name).toBe(c.valid);
			expect(await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge, NOW, 'reject')), c.name).toBe(false);
		}
	});

	it('agrees with core on every domain-separated request and approval vector, both ways', async () => {
		const { cases } = vectors('service_request_domain.json');
		expect(cases.length).toBeGreaterThanOrEqual(46);
		for (const c of cases) {
			for (const [legacy, expected] of [['accept', c.valid], ['reject', c.valid_reject]] as [Legacy, boolean][]) {
				const valid = c.kind === 'request'
					? await ok(verifyRequest(c.signed, c.now, legacy))
					: await ok(verifyApproval(c.approval, c.issued, c.now, legacy));
				expect(valid, `${c.name} with ${legacy}`).toBe(expected);
			}
		}
	});

	it('defaults to accept: the old vectors pass as before, and none passes with reject', async () => {
		for (const c of vectors('sign_in.json').cases) {
			expect(await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge)), c.name).toBe(c.valid);
			expect(await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge, NOW, 'reject')), c.name).toBe(false);
		}
		for (const c of vectors('service_request.json').cases) {
			const run = (legacy?: Legacy) => c.kind === 'request'
				? ok(verifyRequest(c.signed, c.now, legacy))
				: ok(verifyApproval(c.approval, c.issued, c.now, legacy));
			expect(await run(), c.name).toBe(c.valid);
			expect(await run('reject'), c.name).toBe(false);
		}
	});

	it('says which form it checked', async () => {
		const { cases } = vectors('service_request_domain.json');
		const find = (name: string) => cases.find((c: { name: string }) => c.name === name);
		expect((await verifyRequest(find('valid_check_in').signed, NOW)).form).toBe('domain');
		expect((await verifyRequest(find('request_legacy_form').signed, NOW)).form).toBe('legacy');
		const mixed = find('approval_for_legacy_request');
		expect(await verifyApproval(mixed.approval, mixed.issued, NOW)).toMatchObject({ form: 'domain', requestForm: 'legacy' });
	});

	it('refuses any other value', async () => {
		const [c] = vectors('service_request_domain.json').cases;
		for (const bad of ['maybe', 'ACCEPT', '', 1, null]) {
			await expect(verifyRequest(c.signed, c.now, bad as Legacy), String(bad)).rejects.toBeInstanceOf(KeystoneCoreError);
			await expect(verifyAs(c.signed, 'request', bad as Legacy), String(bad)).rejects.toBeInstanceOf(KeystoneCoreError);
		}
		await expect(verifyAs(c.signed, 'generic' as SignatureKind)).rejects.toBeInstanceOf(KeystoneCoreError);
	});
});

describe('what the app signs', () => {
	const service = new Uint8Array(32).fill(0x31);
	const person = new Uint8Array(32).fill(0x33);
	const issued = signMessage(service, 'request', JSON.stringify({
		kind: 'keystone.request', v: 1, service: 'Front desk', origin: ORIGIN, purpose: 'link',
		nonce: 'b2'.repeat(16), issued_at: NOW - 10, expires_at: NOW + 110,
		relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00',
	}));

	it('an approval is signed as an approval, and core takes it with the old form refused', async () => {
		const p = await prepare({ type: 'ks_request', request: issued, relaySecret: 'ab'.repeat(32) }, {}, NOW);
		const toSign = await contentToSign(p, {}, NOW);
		expect(toSign.kind).toBe('approval');
		const approval = signMessage(person, 'approval', toSign.content);
		expect(await verifyApproval(approval, issued, NOW, 'reject')).toMatchObject({ purpose: 'link', form: 'domain', requestForm: 'domain' });
		// The same text under any other kind is no approval.
		for (const kind of SIGNATURE_KINDS.filter(k => k !== 'approval')) {
			const other = signMessage(person, kind, toSign.content);
			expect(await ok(verifyApproval(other, issued, NOW)), kind).toBe(false);
		}
	});

	it('an old code gets its bare challenge signed with no kind, in the bytes it always had', async () => {
		const challenge = 'ab'.repeat(32);
		const toSign = await contentToSign(await prepare(parseQr(JSON.stringify({ type: 'ks_sign', challenge, origin: ORIGIN })), {}, NOW), {}, NOW);
		expect(toSign).toEqual({ kind: null, content: challenge });
		// ks_add_device, the other old code, is no longer taken at all.
		expect(() => parseQr(JSON.stringify({ type: 'ks_add_device', challenge, origin: ORIGIN, relay: 'wss://relay.example.com', pairingId: '3f2a9c1e-0b7d-4e55' })))
			.toThrow(Refused);
		// The old signer against the vector made before any of this existed.
		const old = vectors('signed_message.json');
		const legacy = old.cases.find((c: { name: string }) => c.name === 'ed25519_legacy');
		expect(signBareChallengeLegacy(hexToBytes(old.keys.ed25519_private_hex), legacy.message.content)).toBe(legacy.message.signature);
		// Written out: Ed25519 over the UTF-8 of the Blake3 hex of the challenge, nothing else.
		const hashHex = bytesToHex(blake3(new TextEncoder().encode(challenge)));
		expect(signBareChallengeLegacy(person, challenge)).toBe(bytesToHex(ed25519.sign(new TextEncoder().encode(hashHex), person)));
	});
});
