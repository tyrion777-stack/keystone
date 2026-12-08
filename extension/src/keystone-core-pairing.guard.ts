// Test helper: what the extension's approval flow does with a pair request. Kept apart from
// the test so the same test body runs in the app with the app's own flow.
import { expect } from 'vitest';
import { prepareApproval, Refused } from './requests';
import type { SignedMessage } from '../../wasm/js/keystone-core';

export async function GUARD(request: SignedMessage, now: number): Promise<void> {
  await expect(prepareApproval(request, 'https://desk.example.com', {}, now)).rejects.toBeInstanceOf(Refused);
}
