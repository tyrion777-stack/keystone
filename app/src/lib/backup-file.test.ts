// The backup file: one JSON object around a v3 key blob. Anything that is not exactly that is
// refused before a password is asked for.

import { beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex } from '@noble/hashes/utils.js';
import { getPublicKeyHex } from './crypto';
import {
	BACKUP_FILE_MAX_BYTES,
	BackupFileError,
	backupFileName,
	createBackupFile,
	makeBackupFile,
	openBackupFile,
	parseBackupFile,
} from './backup-file';
import { blobFromBase64, blobToBase64, encryptSeed } from './key-blob';
import { APP_V2_HEX, FIXTURE_SEED } from './key-blob.fixtures';

const SLOW = 180_000;

const vectors = JSON.parse(readFileSync(
	fileURLToPath(new URL('../../../test-vectors/key_blob_v3.json', import.meta.url)), 'utf8')) as {
	valid: { name: string; password: string; seed: string; pubkey: string; blob: string; file: string }[];
};
const V = vectors.valid[0];
const good = () => ({ keystone: 'key-backup', v: 3, pubkey: V.pubkey, blob: V.blob }) as Record<string, unknown>;
const text = (o: unknown) => JSON.stringify(o);

describe('parseBackupFile', () => {
	it('reads the file in the shared vectors', () => {
		for (const v of vectors.valid) {
			const parsed = parseBackupFile(v.file);
			expect(parsed.pubkey).toBe(v.pubkey);
			expect(parsed.blob).toEqual(blobFromBase64(v.blob));
		}
	});

	it('reads it with other spacing and field order', () => {
		const { keystone, v, pubkey, blob } = good();
		expect(parseBackupFile(JSON.stringify({ blob, pubkey, v, keystone }, null, 2) + '\n').pubkey).toBe(V.pubkey);
	});

	it('writes what it reads', () => {
		const file = makeBackupFile(V.pubkey, blobFromBase64(V.blob));
		expect(file).toBe(V.file);
		expect(parseBackupFile(file)).toEqual({ pubkey: V.pubkey, blob: blobFromBase64(V.blob) });
	});

	const blobBytes = () => blobFromBase64(V.blob);
	const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
	const urlBlob = V.blob.replace(/\+/g, '-').replace(/\//g, '_');

	const rejected: [string, string][] = [
		['empty', ''],
		['not JSON', 'keystone key-backup'],
		['JSON null', 'null'],
		['a string', text(V.file)],
		['an array', text([good()])],
		['an array of the values', text(['key-backup', 3, V.pubkey, V.blob])],
		['no fields', '{}'],
		['an unknown field', text({ ...good(), note: 'mine' })],
		['an extra field named like a prototype one', V.file.replace('{', '{"__proto__":{},')],
		['a field given twice', V.file.replace('{', '{"v":3,')],
		['a field given twice with another value first', V.file.replace('{', `{"pubkey":"${'0'.repeat(64)}",`)],
		['no keystone field', text({ v: 3, pubkey: V.pubkey, blob: V.blob })],
		['another kind of file', text({ ...good(), keystone: 'key' })],
		['keystone not a string', text({ ...good(), keystone: true })],
		['no v', text({ keystone: 'key-backup', pubkey: V.pubkey, blob: V.blob })],
		['v 2', text({ ...good(), v: 2 })],
		['v 4', text({ ...good(), v: 4 })],
		['v as a string', text({ ...good(), v: '3' })],
		['v 3.5', text({ ...good(), v: 3.5 })],
		['v null', text({ ...good(), v: null })],
		['no pubkey', text({ keystone: 'key-backup', v: 3, blob: V.blob })],
		['pubkey too short', text({ ...good(), pubkey: V.pubkey.slice(2) })],
		['pubkey too long', text({ ...good(), pubkey: V.pubkey + '00' })],
		['pubkey in upper case', text({ ...good(), pubkey: V.pubkey.toUpperCase() })],
		['pubkey with a prefix', text({ ...good(), pubkey: 'ed25519:' + V.pubkey })],
		['pubkey not hex', text({ ...good(), pubkey: 'g' + V.pubkey.slice(1) })],
		['pubkey not a string', text({ ...good(), pubkey: 7 })],
		['no blob', text({ keystone: 'key-backup', v: 3, pubkey: V.pubkey })],
		['blob not a string', text({ ...good(), blob: [...blobBytes()] })],
		['blob not base64', text({ ...good(), blob: '!'.repeat(104) })],
		['blob as base64url', text({ ...good(), blob: urlBlob })],
		['blob without its padding', text({ ...good(), blob: V.blob.slice(0, -1) })],
		['blob with a space', text({ ...good(), blob: V.blob.slice(0, 50) + ' ' + V.blob.slice(50) })],
		['blob with a line break', text({ ...good(), blob: V.blob + '\n' })],
		['blob as hex', text({ ...good(), blob: bytesToHex(blobBytes()) })],
		['blob of 76 bytes', text({ ...good(), blob: b64(blobBytes().slice(0, 76)) })],
		['blob of 78 bytes', text({ ...good(), blob: b64(new Uint8Array([...blobBytes(), 0])) })],
		['blob empty', text({ ...good(), blob: '' })],
		['blob starting 0x02', text({ ...good(), blob: b64(new Uint8Array([0x02, ...blobBytes().slice(1)])) })],
		['blob starting 0x04', text({ ...good(), blob: b64(new Uint8Array([0x04, ...blobBytes().slice(1)])) })],
		["the app's own v2 blob", text({ ...good(), v: 2, blob: b64(Uint8Array.from(APP_V2_HEX.match(/../g)!, h => parseInt(h, 16))) })],
		["the app's own v2 blob called v 3", text({ ...good(), blob: b64(Uint8Array.from(APP_V2_HEX.match(/../g)!, h => parseInt(h, 16))) })],
		['over 4 KiB of spaces', V.file + ' '.repeat(BACKUP_FILE_MAX_BYTES)],
		['one byte over 4 KiB', V.file + ' '.repeat(BACKUP_FILE_MAX_BYTES - V.file.length + 1)],
		// 4096 UTF-16 units before the brace, but more bytes than that as UTF-8.
		['over 4 KiB as UTF-8 only', ' '.repeat(2000) + V.file],
		['a byte order mark', '﻿' + V.file],
		['two objects', V.file + V.file],
	];

	for (const [name, file] of rejected) {
		it(`refuses: ${name}`, () => {
			expect(() => parseBackupFile(file)).toThrow(BackupFileError);
		});
	}

	it('refuses what is not text', () => {
		for (const file of [undefined, null, 3, {}, good(), new Uint8Array(4)]) {
			expect(() => parseBackupFile(file as unknown as string)).toThrow(BackupFileError);
		}
	});

	it('accepts exactly 4 KiB', () => {
		expect(BACKUP_FILE_MAX_BYTES).toBe(4096);
		const file = V.file + ' '.repeat(BACKUP_FILE_MAX_BYTES - V.file.length);
		expect(parseBackupFile(file).pubkey).toBe(V.pubkey);
	});
});

describe('openBackupFile', () => {
	it('opens the files in the shared vectors', async () => {
		for (const v of vectors.valid) {
			const opened = await openBackupFile(v.file, v.password);
			expect(bytesToHex(opened.seed)).toBe(v.seed);
			expect(opened.pubkey).toBe(v.pubkey);
		}
	}, SLOW);

	it('refuses the wrong password', async () => {
		await expect(openBackupFile(V.file, V.password + '!')).rejects.toThrow(/wrong password/i);
	}, SLOW);

	it('refuses a file whose pubkey is not the key inside', async () => {
		const other = vectors.valid[1];
		const file = makeBackupFile(other.pubkey, blobFromBase64(V.blob));
		await expect(openBackupFile(file, V.password)).rejects.toThrow(BackupFileError);
		await expect(openBackupFile(file, V.password)).rejects.toThrow(/does not match/i);
	}, SLOW);
});

describe('createBackupFile', () => {
	const password = 'dummy backup password';
	let file = '';
	beforeAll(async () => {
		file = await createBackupFile(FIXTURE_SEED, password);
	}, SLOW);

	it('makes a file that opens to the same key', async () => {
		expect(new TextEncoder().encode(file).length).toBeLessThan(BACKUP_FILE_MAX_BYTES);
		expect(Object.keys(JSON.parse(file))).toEqual(['keystone', 'v', 'pubkey', 'blob']);
		const opened = await openBackupFile(file, password);
		expect(opened.seed).toEqual(FIXTURE_SEED);
		expect(opened.pubkey).toBe(getPublicKeyHex(FIXTURE_SEED));
	}, SLOW);

	it('holds a v3 blob and nothing of the seed in the clear', () => {
		const parsed = parseBackupFile(file);
		expect(parsed.blob.length).toBe(77);
		expect(parsed.blob[0]).toBe(0x03);
		expect(file).not.toContain(bytesToHex(FIXTURE_SEED));
		expect(blobToBase64(parsed.blob)).toBe(JSON.parse(file).blob);
	});

	it('refuses a password under 12 code points, before any key derivation', async () => {
		await expect(createBackupFile(FIXTURE_SEED, 'elevenchars')).rejects.toThrow(/at least 12/);
		await expect(createBackupFile(FIXTURE_SEED, '')).rejects.toThrow(/required/i);
		await expect(createBackupFile(FIXTURE_SEED, '\u{1F511}'.repeat(11))).rejects.toThrow(/at least 12/);
	});

	it('refuses a seed that is not 32 bytes', async () => {
		await expect(createBackupFile(new Uint8Array(16), password)).rejects.toThrow(/32 bytes/);
	});

	it('a v3 blob made here also opens as a backup', async () => {
		const blob = await encryptSeed(FIXTURE_SEED, password);
		const made = makeBackupFile(getPublicKeyHex(FIXTURE_SEED), blob);
		expect((await openBackupFile(made, password)).seed).toEqual(FIXTURE_SEED);
	}, SLOW);
});

describe('backupFileName', () => {
	it('is a plain .json name with the start of the public key', () => {
		expect(backupFileName(V.pubkey)).toBe(`keystone-backup-${V.pubkey.slice(0, 8)}.json`);
		expect(() => backupFileName('../../etc')).toThrow(BackupFileError);
	});
});
