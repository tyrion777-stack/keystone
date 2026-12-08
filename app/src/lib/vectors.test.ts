// The shared vectors, run through the JavaScript wrapper (wasm/js/keystone-core.ts) the app uses.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { KeystoneCoreError, keyFingerprint, verifyRequest, type Legacy } from '../../../wasm/js/keystone-core';

function vectors(name: string) {
	const path = fileURLToPath(new URL(`../../../test-vectors/${name}`, import.meta.url));
	return JSON.parse(readFileSync(path, 'utf8'));
}

const refused = (e: unknown) => {
	if (!(e instanceof KeystoneCoreError)) throw e;
	return null;
};

describe('test-vectors/service_request.json', () => {
	it('agrees with core on every service request', async () => {
		const { cases } = vectors('service_request.json');
		for (const c of cases.filter((c: { kind: string }) => c.kind === 'request')) {
			const valid = await verifyRequest(c.signed, c.now).then(() => true, e => refused(e) ?? false);
			expect(valid, c.name).toBe(c.valid);
		}
	});
});

describe('test-vectors/service_request_reply.json', () => {
	const { cases } = vectors('service_request_reply.json');

	it('has cases', () => {
		expect(cases.length).toBeGreaterThan(20);
	});

	for (const legacy of ['accept', 'reject'] as Legacy[]) {
		it(`agrees on valid${legacy === 'reject' ? '_reject' : ''} and hands on exactly the signed reply`, async () => {
			for (const c of cases) {
				const want = legacy === 'accept' ? c.valid : c.valid_reject;
				const got = await verifyRequest(c.signed, c.now, legacy).catch(refused);
				expect(got !== null, `${c.name} (${legacy})`).toBe(want);
				if (got) {
					const r = got.request;
					const reply = r.relay === undefined && r.channel === undefined ? null : { relay: r.relay, channel: r.channel };
					expect(reply, c.name).toEqual(c.reply);
					if (c.reply === null) expect(Object.keys(r), c.name).not.toContain('relay');
				}
			}
		});
	}
});

describe('test-vectors/key_fingerprint.json', () => {
	it('agrees on every fingerprint, and refuses what is not a wire key', async () => {
		const { cases } = vectors('key_fingerprint.json');
		expect(cases.length).toBeGreaterThan(10);
		for (const c of cases) {
			const got = await keyFingerprint(c.key).catch(refused);
			if (c.valid) {
				expect(got, c.name).toBe(c.fingerprint);
				expect(got, c.name).toMatch(/^[0-9a-f]{4}( [0-9a-f]{4}){4}$/);
			} else {
				expect(got, c.name).toBeNull();
			}
		}
	});
});
