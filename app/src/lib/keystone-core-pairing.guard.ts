// Test helper: what the app's scan flow does with a pair request. Kept apart from the test so
// the same test body runs in the extension with the extension's own flow.
import { expect } from 'vitest';
import { prepare, Refused } from './requests';
import type { SignedMessage } from '../../../wasm/js/keystone-core';

export async function GUARD(request: SignedMessage, now: number): Promise<void> {
	await expect(prepare({ type: 'ks_request', request, relay: 'wss://relay.example.com', channel: 'c0ffee00c0ffee00' }, {}, now)).rejects.toBeInstanceOf(Refused);
}
