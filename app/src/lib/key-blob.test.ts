// The encrypted key blob: the v3 format shared with the extension, and the reader for what this
// app wrote before it. Argon2id is slow on purpose, so these tests take a while.

import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import * as appCrypto from './crypto';
import { getPublicKeyHex } from './crypto';
import * as keyBlob from './key-blob';
import {
	ARGON2_PARAMS,
	KEY_BLOB_LEN,
	KeyFormatError,
	blobFromBase64,
	blobToBase64,
	decryptLegacyAppV2,
	decryptSeed,
	encryptSeed,
	lastKdfTiming,
	openStoredSeed,
	setKdfWorkerFactory,
	storedKeyVersion,
} from './key-blob';
import { handleKdfRequest, type KdfRequest, type KdfResponse } from './key-blob-kdf';
import { APP_V2_HEX, FIXTURE_PASSWORD, FIXTURE_SEED } from './key-blob.fixtures';

const SLOW = 180_000;

interface Valid { name: string; password: string; seed: string; pubkey: string; blob: string }
interface Invalid { name: string; password: string; blob: string; why: string }
const vectors = JSON.parse(readFileSync(
	fileURLToPath(new URL('../../../test-vectors/key_blob_v3.json', import.meta.url)), 'utf8')) as {
	argon2id: { m_kib: number; t: number; p: number; dk_len: number };
	valid: Valid[];
	invalid: Invalid[];
};
const rawB64 = (b64: string) => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

// One v3 blob for the tests that only read one: each Argon2id run costs seconds.
let V3: Uint8Array = new Uint8Array();
beforeAll(async () => {
	V3 = await encryptSeed(FIXTURE_SEED, FIXTURE_PASSWORD);
}, SLOW);

describe('Argon2id parameters', () => {
	it('are 64 MiB, 3 passes, 1 lane, 32 bytes, and frozen', () => {
		expect(ARGON2_PARAMS).toEqual({ m: 65536, t: 3, p: 1, dkLen: 32 });
		expect(Object.isFrozen(ARGON2_PARAMS)).toBe(true);
	});

	it('are the ones the shared vectors name', () => {
		expect(vectors.argon2id).toEqual({ m_kib: 65536, t: 3, p: 1, dk_len: 32 });
	});
});

describe('v3 blob', () => {
	it('is 0x03 || salt(16) || nonce(12) || ct(48) and opens again', async () => {
		expect(KEY_BLOB_LEN).toBe(77);
		expect(V3.length).toBe(77);
		expect(V3[0]).toBe(0x03);
		expect(await decryptSeed(V3, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
	}, SLOW);

	it('uses a fresh salt and nonce each time', async () => {
		const again = await encryptSeed(FIXTURE_SEED, FIXTURE_PASSWORD);
		expect(bytesToHex(again.slice(1, 17))).not.toBe(bytesToHex(V3.slice(1, 17)));
		expect(bytesToHex(again.slice(17, 29))).not.toBe(bytesToHex(V3.slice(17, 29)));
	}, SLOW);

	it('refuses a seed that is not 32 bytes', async () => {
		await expect(encryptSeed(new Uint8Array(31), FIXTURE_PASSWORD)).rejects.toThrow(/32 bytes/);
		await expect(encryptSeed(new Uint8Array(33), FIXTURE_PASSWORD)).rejects.toThrow(/32 bytes/);
	});

	it('refuses the wrong password', async () => {
		await expect(decryptSeed(V3, FIXTURE_PASSWORD + 'x')).rejects.toThrow(/wrong password/i);
		await expect(decryptSeed(V3, '')).rejects.toThrow(/wrong password/i);
	}, SLOW);

	it('refuses a blob with any header byte changed', async () => {
		for (let i = 0; i < 29; i++) {
			const changed = new Uint8Array(V3);
			changed[i] ^= 0x01;
			await expect(decryptSeed(changed, FIXTURE_PASSWORD), `byte ${i}`).rejects.toThrow();
		}
	}, SLOW);

	it('refuses a blob with the ciphertext or tag changed', async () => {
		for (const i of [29, 60, 61, 76]) {
			const changed = new Uint8Array(V3);
			changed[i] ^= 0x80;
			await expect(decryptSeed(changed, FIXTURE_PASSWORD), `byte ${i}`).rejects.toThrow(/wrong password/i);
		}
	}, SLOW);

	it('refuses a bad length or version before any key derivation', async () => {
		const before = lastKdfTiming();
		for (const len of [0, 1, 29, 76, 78, 154]) {
			const blob = new Uint8Array(len);
			blob.set(V3.slice(0, len));
			await expect(decryptSeed(blob, FIXTURE_PASSWORD), `length ${len}`).rejects.toBeInstanceOf(KeyFormatError);
		}
		for (const version of [0x00, 0x01, 0x02, 0x04, 0xff]) {
			const blob = new Uint8Array(V3);
			blob[0] = version;
			await expect(decryptSeed(blob, FIXTURE_PASSWORD), `version ${version}`).rejects.toBeInstanceOf(KeyFormatError);
		}
		expect(lastKdfTiming()).toBe(before);
	});
});

describe('test-vectors/key_blob_v3.json', () => {
	it('has cases of both kinds', () => {
		expect(vectors.valid.length).toBeGreaterThanOrEqual(2);
		expect(vectors.invalid.length).toBeGreaterThanOrEqual(10);
	});

	for (const v of vectors.valid) {
		it(`opens: ${v.name}`, async () => {
			const seed = await decryptSeed(blobFromBase64(v.blob), v.password);
			expect(bytesToHex(seed)).toBe(v.seed);
			expect(getPublicKeyHex(seed)).toBe(v.pubkey);
		}, SLOW);
	}

	for (const v of vectors.invalid) {
		it(`refuses: ${v.name}`, async () => {
			await expect(decryptSeed(rawB64(v.blob), v.password)).rejects.toThrow();
		}, SLOW);
	}
});

describe('base64 of a blob', () => {
	it('round trips', () => {
		expect(blobFromBase64(blobToBase64(V3))).toEqual(V3);
		expect(blobToBase64(V3)).toMatch(/^[A-Za-z0-9+/]{103}=$/);
	});

	it('refuses anything that is not the base64 of a v3 blob', () => {
		const good = blobToBase64(V3);
		const bad = [
			'', 'not base64!', good.slice(0, -1), good + '=', ' ' + good, good + '\n',
			good.replace(/\+/g, '-').replace(/\//g, '_').replace('=', ''), // base64url
			btoa(String.fromCharCode(...V3.slice(0, 76))),
			btoa(String.fromCharCode(...V3, 0)),
			btoa(String.fromCharCode(0x02, ...V3.slice(1))),
			// Not canonical: the unused bits of the last character are set.
			good.slice(0, -2) + String.fromCharCode(good.charCodeAt(good.length - 2) + 1) + '=',
		];
		for (const b of bad) expect(() => blobFromBase64(b), JSON.stringify(b)).toThrow(KeyFormatError);
	});
});

describe("the app's own v2 blob", () => {
	it('still opens', async () => {
		expect(storedKeyVersion(APP_V2_HEX)).toBe(2);
		expect(await decryptLegacyAppV2(APP_V2_HEX, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
		expect(await openStoredSeed(APP_V2_HEX, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
	}, SLOW);

	it('refuses the wrong password', async () => {
		await expect(openStoredSeed(APP_V2_HEX, 'not the password')).rejects.toThrow(/wrong password/i);
	}, SLOW);

	it('is not a v3 blob: the v3 reader refuses it', async () => {
		await expect(decryptSeed(hexToBytes(APP_V2_HEX), FIXTURE_PASSWORD)).rejects.toBeInstanceOf(KeyFormatError);
		expect(() => blobFromBase64(blobToBase64(hexToBytes(APP_V2_HEX)))).toThrow(KeyFormatError);
	});

	it('refuses hex that is not exactly a v2 blob', async () => {
		for (const hex of ['', '02', APP_V2_HEX.slice(2), APP_V2_HEX + '00', '03' + APP_V2_HEX.slice(2), APP_V2_HEX.toUpperCase()]) {
			await expect(decryptLegacyAppV2(hex, FIXTURE_PASSWORD), hex.slice(0, 8)).rejects.toBeInstanceOf(KeyFormatError);
		}
	});
});

describe('what storage holds', () => {
	it('opens a v3 blob stored as base64', async () => {
		const stored = blobToBase64(V3);
		expect(storedKeyVersion(stored)).toBe(3);
		expect(await openStoredSeed(stored, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
	}, SLOW);

	it('refuses anything else', async () => {
		for (const stored of ['', 'null', '{}', bytesToHex(V3), APP_V2_HEX.slice(0, -2)]) {
			expect(() => storedKeyVersion(stored), stored.slice(0, 8)).toThrow(KeyFormatError);
			await expect(openStoredSeed(stored, FIXTURE_PASSWORD)).rejects.toBeInstanceOf(KeyFormatError);
		}
	});
});

describe('nothing writes v2', () => {
	it('every blob this build makes is v3', async () => {
		const blob = await encryptSeed(FIXTURE_SEED, 'x');
		expect(blob[0]).toBe(0x03);
		expect(storedKeyVersion(blobToBase64(blob))).toBe(3);
	}, SLOW);

	it('crypto.ts no longer seals or opens key blobs', () => {
		expect(Object.keys(appCrypto)).not.toContain('encryptSeed');
		expect(Object.keys(appCrypto)).not.toContain('decryptSeed');
	});

	it('key-blob.ts has one function that seals, and it is the v3 one', () => {
		const sealing = Object.keys(keyBlob).filter(name => /encrypt|seal|write/i.test(name));
		expect(sealing).toEqual(['encryptSeed']);
	});

	it('the 32 MiB derivation is reachable only from the v2 reader', () => {
		const dir = fileURLToPath(new URL('.', import.meta.url));
		const sources = (d: string): string[] =>
			readdirSync(d, { withFileTypes: true }).flatMap(e =>
				e.isDirectory() ? sources(`${d}/${e.name}`)
				: /\.(ts|svelte)$/.test(e.name) && !/\.(test|fixtures)\.ts$/.test(e.name) ? [`${d}/${e.name}`] : []);
		const uses: string[] = [];
		for (const file of sources(`${dir}/..`)) {
			const text = readFileSync(file, 'utf8');
			const name = file.slice(file.lastIndexOf('/') + 1);
			for (const m of text.matchAll(/'legacy-app-v2'|32768|gcm\(/g)) uses.push(`${name}: ${m[0]}`);
		}
		// The parameters and their name in the derivation module; one use of the name, in
		// decryptLegacyAppV2; and the cipher called twice with additional data (v3) and once
		// without (the v2 reader, which only opens).
		expect(uses.sort()).toEqual([
			"key-blob-kdf.ts: 'legacy-app-v2'",
			"key-blob-kdf.ts: 'legacy-app-v2'",
			'key-blob-kdf.ts: 32768',
			"key-blob.ts: 'legacy-app-v2'",
			'key-blob.ts: gcm(',
			'key-blob.ts: gcm(',
			'key-blob.ts: gcm(',
		]);
		const text = readFileSync(`${dir}/key-blob.ts`, 'utf8');
		expect(text.match(/gcm\([^)]*\)\.encrypt/g)).toEqual(['gcm(key, nonce, header).encrypt']);
	});
});

// The page runs Argon2id in a Web Worker (key-blob.worker.ts), which Node does not have. These
// drive the same message handler through a stand-in for the Worker.
describe('key derivation off the main thread', () => {
	afterEach(() => setKdfWorkerFactory(null));

	class FakeWorker {
		static made = 0;
		static terminated = 0;
		onmessage: ((e: { data: KdfResponse }) => void) | null = null;
		onerror: ((e: unknown) => void) | null = null;
		constructor() { FakeWorker.made++; }
		postMessage(request: KdfRequest) {
			setTimeout(() => this.onmessage?.({ data: handleKdfRequest(request) }), 0);
		}
		terminate() { FakeWorker.terminated++; }
	}

	it('gives the same key as the main thread, and stops the worker', async () => {
		expect(lastKdfTiming()?.where).toBe('main');
		setKdfWorkerFactory(() => new FakeWorker() as unknown as Worker);
		expect(await decryptSeed(V3, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
		expect(lastKdfTiming()?.where).toBe('worker');
		expect(lastKdfTiming()!.ms).toBeGreaterThan(0);
		expect(FakeWorker.made).toBe(1);
		expect(FakeWorker.terminated).toBe(1);
	}, SLOW);

	it('falls back to the main thread when the worker cannot start or fails', async () => {
		setKdfWorkerFactory(() => { throw new Error('no workers here'); });
		expect(await decryptSeed(V3, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
		expect(lastKdfTiming()?.where).toBe('main');

		class Broken extends FakeWorker {
			postMessage() { setTimeout(() => this.onerror?.(new Error('failed to load')), 0); }
		}
		setKdfWorkerFactory(() => new Broken() as unknown as Worker);
		expect(await decryptSeed(V3, FIXTURE_PASSWORD)).toEqual(FIXTURE_SEED);
		expect(lastKdfTiming()?.where).toBe('main');
	}, SLOW);

	it('the handler refuses a derivation it does not know', () => {
		const reply = handleKdfRequest({ kdf: 'other' as 'v3', password: new Uint8Array(1), salt: new Uint8Array(16) });
		expect(reply).toEqual({ ok: false, error: expect.any(String) });
		const short = handleKdfRequest({ kdf: 'v3', password: new Uint8Array(1), salt: new Uint8Array(8) });
		expect(short).toEqual({ ok: false, error: expect.any(String) });
	});
});
