// The encrypted key blob.
//
//   v3  0x03 || salt(16) || nonce(12) || ct(48)    77 bytes
//       Argon2id (64 MiB, 3 passes, 1 lane) and AES-256-GCM with the 29-byte header as
//       additional data. Byte for byte the v3 of extension/src/crypto.ts, pinned by
//       test-vectors/key_blob_v3.json. The only format this app writes: into the vault's
//       password slot (vault.ts) and into a backup file (backup-file.ts).
//
//   v2  0x02 || salt(16) || nonce(12) || ct(48)    77 bytes, kept as hex
//       What this app wrote before v3: Argon2id at 32 MiB, no additional data. Read only, to
//       unlock a key an earlier build stored. Its marker is also the marker of the extension's
//       v2, whose Argon2id is 64 MiB: the two cannot be told apart by their bytes, so an app v2
//       blob is never written again and never put in a backup file.
//
// Not the .keystone file format of keystone-core, which uses other Argon2id parameters.

import { gcm } from '@noble/ciphers/aes.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { ARGON2_PARAMS, SALT_LEN, handleKdfRequest, type Kdf, type KdfRequest, type KdfResponse } from './key-blob-kdf';

export { ARGON2_PARAMS };

export const KEY_BLOB_LEN = 77;
const HEADER_LEN = 29; // version || salt || nonce
const SEED_LEN = 32;
const V3_MARKER = 0x03;

const WRONG_PASSWORD = 'Wrong password or corrupted key';

// The blob is in a shape this build will not open. Not a wrong password: asking again cannot
// help.
export class KeyFormatError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'KeyFormatError';
	}
}

// --- v3 ---

export async function encryptSeed(seed: Uint8Array, password: string): Promise<Uint8Array> {
	if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) {
		throw new Error('Private key must be 32 bytes');
	}
	const blob = new Uint8Array(KEY_BLOB_LEN);
	blob[0] = V3_MARKER;
	blob.set(crypto.getRandomValues(new Uint8Array(SALT_LEN)), 1);
	blob.set(crypto.getRandomValues(new Uint8Array(12)), 1 + SALT_LEN);
	const header = blob.slice(0, HEADER_LEN);
	const nonce = header.slice(1 + SALT_LEN);
	const key = await deriveKey('v3', password, header.slice(1, 1 + SALT_LEN));
	try {
		blob.set(gcm(key, nonce, header).encrypt(seed), HEADER_LEN);
	} finally {
		key.fill(0);
	}
	return blob;
}

/** Opens a v3 blob, and only a v3 blob. */
export async function decryptSeed(blob: Uint8Array, password: string): Promise<Uint8Array> {
	if (!(blob instanceof Uint8Array) || blob.length !== KEY_BLOB_LEN || blob[0] !== V3_MARKER) {
		throw new KeyFormatError('Unknown key format');
	}
	const header = blob.slice(0, HEADER_LEN);
	const nonce = header.slice(1 + SALT_LEN);
	const key = await deriveKey('v3', password, header.slice(1, 1 + SALT_LEN));
	try {
		return gcm(key, nonce, header).decrypt(blob.slice(HEADER_LEN));
	} catch {
		throw new Error(WRONG_PASSWORD);
	} finally {
		key.fill(0);
	}
}

// Strict: standard base64 with its padding, exactly 77 bytes, version first, and no other
// spelling of the same bytes.
const V3_BASE64 = /^[A-Za-z0-9+/]{103}=$/;

export function blobToBase64(blob: Uint8Array): string {
	return btoa(String.fromCharCode(...blob));
}

export function blobFromBase64(b64: string): Uint8Array {
	if (typeof b64 !== 'string' || !V3_BASE64.test(b64)) throw new KeyFormatError('Unknown key format');
	const blob = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
	if (blob.length !== KEY_BLOB_LEN || blob[0] !== V3_MARKER || blobToBase64(blob) !== b64) {
		throw new KeyFormatError('Unknown key format');
	}
	return blob;
}

// --- The app's own v2: read only ---

const APP_V2_HEX = /^02[0-9a-f]{152}$/;

export async function decryptLegacyAppV2(hex: string, password: string): Promise<Uint8Array> {
	if (typeof hex !== 'string' || !APP_V2_HEX.test(hex)) throw new KeyFormatError('Unknown key format');
	const blob = hexToBytes(hex);
	const nonce = blob.slice(1 + SALT_LEN, HEADER_LEN);
	const key = await deriveKey('legacy-app-v2', password, blob.slice(1, 1 + SALT_LEN));
	try {
		return gcm(key, nonce).decrypt(blob.slice(HEADER_LEN));
	} catch {
		throw new Error(WRONG_PASSWORD);
	} finally {
		key.fill(0);
	}
}

// --- What earlier builds left in localStorage: base64 of a v3 blob, or the app's v2 as hex.
//     Read once by vault.ts, to move the key into the vault ---

export function storedKeyVersion(stored: string): 2 | 3 {
	if (typeof stored === 'string' && APP_V2_HEX.test(stored)) return 2;
	blobFromBase64(stored);
	return 3;
}

export async function openStoredSeed(stored: string, password: string): Promise<Uint8Array> {
	return storedKeyVersion(stored) === 2
		? decryptLegacyAppV2(stored, password)
		: decryptSeed(blobFromBase64(stored), password);
}

// --- Key derivation, off the main thread where there are workers ---

export interface KdfTiming {
	/** Milliseconds the last Argon2id run took, as the caller saw it. */
	ms: number;
	where: 'worker' | 'main';
}

let timing: KdfTiming | null = null;

/** How long the last key derivation took, and where it ran. Null before the first one. */
export function lastKdfTiming(): KdfTiming | null {
	return timing;
}

type WorkerFactory = () => Worker;

const defaultWorkerFactory: WorkerFactory | null =
	typeof Worker === 'undefined'
		? null
		: () => new Worker(new URL('./key-blob.worker.ts', import.meta.url), { type: 'module' });

let workerFactory = defaultWorkerFactory;

/** For tests: another way to make the worker. Null puts the default back. */
export function setKdfWorkerFactory(factory: WorkerFactory | null): void {
	workerFactory = factory ?? defaultWorkerFactory;
}

// The worker could not be started or died without an answer. Not an answer of "no".
class WorkerUnavailable extends Error {}

function deriveInWorker(factory: WorkerFactory, request: KdfRequest): Promise<Uint8Array> {
	return new Promise((resolve, reject) => {
		let worker: Worker;
		try {
			worker = factory();
		} catch {
			reject(new WorkerUnavailable());
			return;
		}
		const done = (settle: () => void) => {
			worker.terminate();
			settle();
		};
		worker.onmessage = (e: MessageEvent<KdfResponse>) => {
			const reply = e.data;
			if (reply && reply.ok === true && reply.key instanceof Uint8Array && reply.key.length === ARGON2_PARAMS.dkLen) {
				done(() => resolve(reply.key));
			} else {
				const message = reply && reply.ok === false && typeof reply.error === 'string' ? reply.error : 'Key derivation failed';
				done(() => reject(new Error(message)));
			}
		};
		worker.onerror = () => done(() => reject(new WorkerUnavailable()));
		worker.onmessageerror = () => done(() => reject(new WorkerUnavailable()));
		try {
			// A copy goes to the worker; ours is wiped by the caller.
			worker.postMessage(request);
		} catch {
			done(() => reject(new WorkerUnavailable()));
		}
	});
}

// Without workers (the tests), or when the worker fails to start, the same code runs here and
// blocks this thread for as long as it takes.
async function deriveKey(kdf: Kdf, password: string, salt: Uint8Array): Promise<Uint8Array> {
	const request: KdfRequest = { kdf, password: new TextEncoder().encode(password), salt };
	const started = performance.now();
	try {
		if (workerFactory) {
			try {
				const key = await deriveInWorker(workerFactory, request);
				timing = { ms: performance.now() - started, where: 'worker' };
				return key;
			} catch (e) {
				if (!(e instanceof WorkerUnavailable)) throw e;
			}
		}
		const restarted = performance.now();
		const reply = handleKdfRequest(request);
		if (!reply.ok) throw new Error(reply.error);
		timing = { ms: performance.now() - restarted, where: 'main' };
		return reply.key;
	} finally {
		request.password.fill(0);
	}
}
