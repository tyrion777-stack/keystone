// The slow half of opening or sealing a key blob: Argon2id, password to AES key. It is its own
// module, with no DOM in it, so the page can run it in a Web Worker (key-blob.worker.ts) and
// the tests can run it where there are no workers.

import { argon2id } from '@noble/hashes/argon2.js';

// v3: 64 MiB, 3 passes, 1 lane, a 32-byte key. The same as extension/src/crypto.ts, so a blob
// made by one opens in the other. Changing these makes every v3 blob and every backup file
// unreadable: a change needs a new version byte.
export const ARGON2_PARAMS = Object.freeze({ m: 65536, t: 3, p: 1, dkLen: 32 });

// What this app used before v3: 32 MiB. Only for reading what an earlier build left
// in storage (decryptLegacyAppV2 in key-blob.ts). Nothing is sealed with it.
const LEGACY_APP_V2_PARAMS = Object.freeze({ m: 32768, t: 3, p: 1, dkLen: 32 });

export type Kdf = 'v3' | 'legacy-app-v2';

const PARAMS: Readonly<Record<Kdf, Readonly<{ m: number; t: number; p: number; dkLen: number }>>> = Object.freeze({
	v3: ARGON2_PARAMS,
	'legacy-app-v2': LEGACY_APP_V2_PARAMS
});

export const SALT_LEN = 16;

export interface KdfRequest {
	kdf: Kdf;
	/** The password as UTF-8, not normalised. */
	password: Uint8Array;
	salt: Uint8Array;
}

export type KdfResponse = { ok: true; key: Uint8Array } | { ok: false; error: string };

// Blocks its thread for a second or more: that is the cost a password guess has to pay.
// The request may have crossed a thread boundary, so it is checked like any other input.
export function handleKdfRequest(request: KdfRequest): KdfResponse {
	try {
		if (typeof request !== 'object' || request === null) throw new Error('Bad request');
		if (typeof request.kdf !== 'string' || !Object.hasOwn(PARAMS, request.kdf)) {
			throw new Error('Unknown key derivation');
		}
		if (!(request.password instanceof Uint8Array)) throw new Error('Bad password bytes');
		if (!(request.salt instanceof Uint8Array) || request.salt.length !== SALT_LEN) {
			throw new Error('Bad salt');
		}
		return { ok: true, key: argon2id(request.password, request.salt, PARAMS[request.kdf]) };
	} catch (e) {
		return { ok: false, error: e instanceof Error ? e.message : 'Key derivation failed' };
	}
}
