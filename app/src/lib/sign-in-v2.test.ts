// Sign-in content version 2 (it carries `iat`, the time of signing), in the app: keystone-core
// (as WebAssembly) gives the same answers here as it does in Rust on every shared vector. The
// app does not build sign-in content itself: its sign-ins are still the old bare-challenge
// codes.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { KeystoneCoreError, signInContent, verifySignIn, type Legacy } from '../../../wasm/js/keystone-core';

const file = JSON.parse(readFileSync(
	fileURLToPath(new URL('../../../test-vectors/sign_in_v2.json', import.meta.url)), 'utf8'));

const ok = (p: Promise<unknown>) => p.then(() => true, e => {
	if (!(e instanceof KeystoneCoreError)) throw e;
	return false;
});

describe('sign-in version 2 (shared vectors)', () => {
	it('agrees with core on every case, with the old form accepted and refused', async () => {
		expect(file.cases.length).toBeGreaterThanOrEqual(52);
		for (const c of file.cases) {
			for (const [legacy, expected] of [['accept', c.valid], ['reject', c.valid_reject]] as [Legacy, boolean][]) {
				const valid = await ok(verifySignIn(c.signed, c.expected_origin, c.expected_challenge, c.now, legacy));
				expect(valid, `${c.name} with ${legacy}`).toBe(expected);
			}
		}
	});

	it('builds the content byte for byte as core does', async () => {
		const [valid] = file.cases;
		expect(await signInContent(valid.expected_origin, valid.expected_challenge, file.iat)).toBe(valid.signed.content);
	});
});
