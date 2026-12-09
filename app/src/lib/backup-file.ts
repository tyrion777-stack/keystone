// The backup file: the key, sealed with a password of its own, as one small JSON object.
//
//   {"keystone":"key-backup","v":3,"pubkey":"<64 hex>","blob":"<base64 of a 77-byte v3 blob>"}
//
// The blob is the v3 of key-blob.ts, which the browser extension also reads. The pubkey is not
// secret and not trusted: it lets the import screen say whose key the file claims to hold before
// a password is typed, and it is checked against the key once the blob is open.
//
// A file comes from outside the app, so it is read strictly: exactly these four fields, each
// exactly as above, at most 4 KiB. Anything else is refused before a password is asked for.

import { getPublicKeyHex } from './crypto';
import { blobFromBase64, blobToBase64, decryptSeed, encryptSeed, KeyFormatError } from './key-blob';
import { newPasswordProblem } from './password-strength';

export const BACKUP_FILE_MAX_BYTES = 4096;

const KIND = 'key-backup';
const VERSION = 3;
const FIELDS = ['keystone', 'v', 'pubkey', 'blob'];
const PUBKEY = /^[0-9a-f]{64}$/;

export class BackupFileError extends Error {
	constructor(message: string) {
		super(message);
		this.name = 'BackupFileError';
	}
}

export interface BackupFile {
	/** The Ed25519 public key the file says it holds, 64 lowercase hex. Unchecked until opened. */
	pubkey: string;
	/** The 77-byte v3 blob. */
	blob: Uint8Array;
}

const NOT_A_BACKUP = 'This is not a Keystone key backup';

export function parseBackupFile(text: string): BackupFile {
	if (typeof text !== 'string') throw new BackupFileError(NOT_A_BACKUP);
	if (text.length > BACKUP_FILE_MAX_BYTES || new TextEncoder().encode(text).length > BACKUP_FILE_MAX_BYTES) {
		throw new BackupFileError('This file is too large to be a Keystone key backup');
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		throw new BackupFileError(NOT_A_BACKUP);
	}
	if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
		throw new BackupFileError(NOT_A_BACKUP);
	}
	const file = parsed as Record<string, unknown>;
	const keys = Object.keys(file);
	if (keys.length !== FIELDS.length || !FIELDS.every(f => Object.hasOwn(file, f))) {
		throw new BackupFileError(NOT_A_BACKUP);
	}
	if (file.keystone !== KIND) throw new BackupFileError(NOT_A_BACKUP);
	if (file.v !== VERSION) {
		throw new BackupFileError('This backup is in a format this version of Keystone does not read');
	}
	if (typeof file.pubkey !== 'string' || !PUBKEY.test(file.pubkey)) {
		throw new BackupFileError('This backup is damaged: its public key is not valid');
	}
	let blob: Uint8Array;
	try {
		blob = blobFromBase64(file.blob as string);
	} catch (e) {
		if (!(e instanceof KeyFormatError)) throw e;
		throw new BackupFileError('This backup is damaged: its key is not in the v3 format');
	}

	// JSON.parse keeps the last of a field given twice and says nothing. Every value is now
	// known to hold no quote, so a field name followed by a colon can only be a field.
	if ((text.match(/"(?:keystone|v|pubkey|blob)"\s*:/g) ?? []).length !== FIELDS.length) {
		throw new BackupFileError(NOT_A_BACKUP);
	}
	return { pubkey: file.pubkey, blob };
}

export function makeBackupFile(pubkey: string, blob: Uint8Array): string {
	if (typeof pubkey !== 'string' || !PUBKEY.test(pubkey)) throw new BackupFileError('Bad public key');
	const text = JSON.stringify({ keystone: KIND, v: VERSION, pubkey, blob: blobToBase64(blob) });
	parseBackupFile(text); // refuses a blob that is not v3
	return text;
}

export interface OpenedBackup {
	seed: Uint8Array;
	pubkey: string;
}

/** Opens a backup file with its password. The key inside must be the one the file names. */
export async function openBackupFile(text: string, password: string): Promise<OpenedBackup> {
	const { pubkey, blob } = parseBackupFile(text);
	const seed = await decryptSeed(blob, password);
	if (seed.length !== 32 || getPublicKeyHex(seed) !== pubkey) {
		seed.fill(0);
		throw new BackupFileError('The key in this backup does not match the public key it names');
	}
	return { seed, pubkey };
}

/**
 * Seals the key with the backup password and returns the file's text. The file is opened again
 * with the same password before it is returned, so a backup that cannot be read is never saved.
 */
export async function createBackupFile(seed: Uint8Array, password: string): Promise<string> {
	if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('Private key must be 32 bytes');
	const problem = newPasswordProblem(password);
	if (problem) throw new Error(problem);

	const pubkey = getPublicKeyHex(seed);
	const text = makeBackupFile(pubkey, await encryptSeed(seed, password));
	const again = await openBackupFile(text, password);
	const same = again.seed.length === seed.length && again.seed.every((b, i) => b === seed[i]);
	again.seed.fill(0);
	if (!same) throw new Error('The backup could not be read back. Nothing was saved.');
	return text;
}

export function backupFileName(pubkey: string): string {
	if (typeof pubkey !== 'string' || !PUBKEY.test(pubkey)) throw new BackupFileError('Bad public key');
	return `keystone-backup-${pubkey.slice(0, 8)}.json`;
}
