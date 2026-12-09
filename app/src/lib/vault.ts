// The key vault. This is the only module that stores or loads the key, and the only one that
// talks to the native plugin (seed-vault.ts). seed-storage.test.ts holds every other file to that.
//
// Where the key is:
//   - On the phone, in the vault the plugin keeps (two Android Keystore keys and a file outside
//     every backup). Its password slot holds the v3 blob of key-blob.ts, sealed with the app
//     password: a new password of at least 12 characters. Its biometric slot, if the person
//     turned it on, holds the key behind a strong biometric.
//   - Unlocked, in session.svelte.ts, in memory, until it locks.
//   - Nowhere in web storage. What an earlier build kept in localStorage is moved into the
//     vault at the first unlock and then deleted. Once a vault exists, anything under those
//     localStorage names is deleted without being read, so an old or planted blob can never
//     take the place of the key in the vault.
//
// Every key that comes out of storage is checked before it is returned: 32 bytes, and its
// public key is the one the vault names.
//
// The key crosses to the plugin as a hex string (biometric slot only). A string cannot be wiped;
// the byte arrays here are.

import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { getPublicKeyHex } from './crypto';
import {
	KeyFormatError,
	blobFromBase64,
	decryptSeed,
	encryptSeed,
	lastKdfTiming,
	openStoredSeed,
	storedKeyVersion
} from './key-blob';
import { createBackupFile, openBackupFile } from './backup-file';
import { newPasswordProblem } from './password-strength';
import {
	SeedVault,
	type BiometricAvailability,
	type SecurityLevel,
	type VaultErrorCode
} from './seed-vault';
import { loadPins, savePins } from './storage';

export type { BiometricAvailability, SecurityLevel, VaultErrorCode };
export { lastKdfTiming };

// Where an earlier build kept the sealed key and its public key. Read once, to move the key
// into the vault; never written.
const LEGACY_SEED = 'ks_encrypted_seed';
const LEGACY_PUBKEY = 'ks_pubkey_hex';

const VAULT_ERROR_CODES: readonly VaultErrorCode[] = [
	'CANCELLED', 'LOCKOUT', 'LOCKOUT_PERMANENT', 'INVALIDATED', 'NOT_ENROLLED', 'NO_HARDWARE', 'NO_VAULT', 'CORRUPT'
];

const SEED_LEN = 32;
const PUBKEY = /^[0-9a-f]{64}$/;
const SEED_HEX = /^[0-9a-f]{64}$/;
const BLOB_HEX = /^[0-9a-f]{154}$/;

/** A failure the screens can act on. `code` says which. */
export class VaultError extends Error {
	readonly code: VaultErrorCode;
	constructor(code: VaultErrorCode, message: string) {
		super(message);
		this.name = 'VaultError';
		this.code = code;
	}
}

/**
 * The password opened a key an earlier build stored, but it is too short to seal the key in the
 * vault. Nothing was changed: ask for a new password and unlock again with both.
 */
export class NewPasswordNeeded extends Error {
	constructor() {
		super('This password is too short for this version. Choose a new one.');
		this.name = 'NewPasswordNeeded';
	}
}

export type VaultState =
	/** No key on this device. */
	| 'none'
	/** A key an earlier build left in localStorage, not yet moved into the vault. */
	| 'legacy'
	| 'vault'
	/** A vault that cannot be read. It can only be deleted. */
	| 'corrupt';

export interface VaultStatus {
	state: VaultState;
	pubkey: string | null;
	biometricEnrolled: boolean;
	biometricAvailable: BiometricAvailability;
	securityLevel: SecurityLevel | null;
}

export interface Unlocked {
	/** The 32-byte key. The session wipes it on lock. */
	seed: Uint8Array;
	pubkey: string;
}

// What the plugin rejected with, as a VaultError if it carries one of the codes.
function fromPlugin(e: unknown): Error {
	if (e instanceof VaultError) return e;
	const code = (e as { code?: unknown } | null)?.code;
	const message = e instanceof Error && e.message ? e.message : 'The key store failed';
	if (typeof code === 'string' && (VAULT_ERROR_CODES as readonly string[]).includes(code)) {
		return new VaultError(code as VaultErrorCode, message);
	}
	return e instanceof Error ? e : new Error(message);
}

async function plugin<T>(call: () => Promise<T>): Promise<T> {
	try {
		return await call();
	} catch (e) {
		throw fromPlugin(e);
	}
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	let diff = 0;
	for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
	return diff === 0;
}

// The check on every key that comes out of storage or goes into it.
function checkSeed(seed: unknown, pubkey: unknown): asserts seed is Uint8Array {
	const ok = seed instanceof Uint8Array && seed.length === SEED_LEN
		&& typeof pubkey === 'string' && PUBKEY.test(pubkey) && getPublicKeyHex(seed) === pubkey;
	if (!ok) {
		if (seed instanceof Uint8Array) seed.fill(0);
		throw new VaultError('CORRUPT', 'The stored key is not the key of this identity');
	}
}

function dropLegacy(): void {
	localStorage.removeItem(LEGACY_SEED);
	localStorage.removeItem(LEGACY_PUBKEY);
}

// Clears what the WebView keeps on disk, then puts the pins back. Called only after the old
// localStorage names are already removed; if the clearing fails the pins are still put back.
async function scrubWebStorage(): Promise<void> {
	const pins = loadPins();
	try {
		await SeedVault.wipeWebStorage();
	} catch {
		// The names are gone from localStorage either way. What may remain is in the WebView's
		// own files until it compacts them.
	}
	savePins(pins);
}

export async function status(): Promise<VaultStatus> {
	const native = await plugin(() => SeedVault.getStatus());
	const base = {
		biometricEnrolled: false,
		biometricAvailable: native.biometricAvailable,
		securityLevel: null
	};
	if (native.exists) {
		// Anti-rollback: with a vault, nothing under the old names is ever read.
		dropLegacy();
		if (native.corrupt || typeof native.pubkey !== 'string' || !PUBKEY.test(native.pubkey)) {
			return { ...base, state: 'corrupt', pubkey: null };
		}
		return {
			state: 'vault',
			pubkey: native.pubkey,
			biometricEnrolled: native.biometricEnrolled === true,
			biometricAvailable: native.biometricAvailable,
			securityLevel: native.securityLevel ?? null
		};
	}
	if (localStorage.getItem(LEGACY_SEED) === null) return { ...base, state: 'none', pubkey: null };
	const pubkey = localStorage.getItem(LEGACY_PUBKEY);
	return { ...base, state: 'legacy', pubkey: pubkey !== null && PUBKEY.test(pubkey) ? pubkey : null };
}

// A vault is never written over: the key in it may have no other copy.
async function refuseIfStored(): Promise<void> {
	const now = await plugin(() => SeedVault.getStatus());
	if (now.exists) throw new Error('A key is already stored on this device. Delete it first.');
}

// Puts the blob in the password slot of a new vault, then reads the vault back and opens it
// with the password. Only a vault that gives the same key back is kept; otherwise it is deleted
// again and the error is thrown, so whatever was there before is still the only copy.
async function storeVerified(seed: Uint8Array, pubkey: string, blob: Uint8Array, password: string): Promise<void> {
	await refuseIfStored();
	try {
		await plugin(() => SeedVault.storePasswordBlob({ pubkey, blob: bytesToHex(blob) }));
		const back = await plugin(() => SeedVault.loadPasswordBlob());
		if (back.pubkey !== pubkey || back.blob !== bytesToHex(blob)) {
			throw new VaultError('CORRUPT', 'The key could not be read back. Nothing was changed.');
		}
		const again = await decryptSeed(hexToBytes(back.blob), password);
		const same = sameBytes(again, seed);
		again.fill(0);
		if (!same) throw new VaultError('CORRUPT', 'The key could not be read back. Nothing was changed.');
	} catch (e) {
		await SeedVault.wipe().catch(() => {});
		throw e;
	}
}

/**
 * Stores a key on a device that has none, sealed with a new password of at least 12
 * characters. Returns its public key. The caller keeps `seed` (for the session).
 */
export async function create(seed: Uint8Array, password: string): Promise<string> {
	if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) throw new Error('Private key must be 32 bytes');
	const problem = newPasswordProblem(password);
	if (problem) throw new Error(problem);
	await refuseIfStored();
	const pubkey = getPublicKeyHex(seed);
	const blob = await encryptSeed(seed, password);
	await storeVerified(seed, pubkey, blob, password);
	// A device with a vault has nothing under the old names.
	dropLegacy();
	return pubkey;
}

async function openVault(password: string): Promise<Unlocked> {
	const stored = await plugin(() => SeedVault.loadPasswordBlob());
	if (typeof stored.blob !== 'string' || !BLOB_HEX.test(stored.blob)) {
		throw new VaultError('CORRUPT', 'The stored key is damaged');
	}
	let seed: Uint8Array;
	try {
		seed = await decryptSeed(hexToBytes(stored.blob), password);
	} catch (e) {
		if (e instanceof KeyFormatError) throw new VaultError('CORRUPT', 'The stored key is damaged');
		throw e;
	}
	checkSeed(seed, stored.pubkey);
	return { seed, pubkey: stored.pubkey };
}

// Opens what an earlier build left in localStorage and moves it into the vault. The old copy
// is deleted only after the vault has given the same key back.
async function openLegacy(password: string, newPassword?: string): Promise<Unlocked> {
	const stored = localStorage.getItem(LEGACY_SEED);
	if (stored === null) throw new VaultError('NO_VAULT', 'No key is stored on this device');
	const named = localStorage.getItem(LEGACY_PUBKEY);

	let version: 2 | 3;
	try {
		version = storedKeyVersion(stored);
	} catch {
		throw new VaultError('CORRUPT', 'The stored key is damaged');
	}
	const seed = await openStoredSeed(stored, password);
	try {
		if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) {
			throw new VaultError('CORRUPT', 'The stored key is damaged');
		}
		const pubkey = getPublicKeyHex(seed);
		// The old build stored the public key beside the blob. If it is there, it must agree.
		if (named !== null) checkSeed(seed, named);

		// The vault takes a v3 blob under a password that passes today's rule. A v3 blob under
		// such a password moves as it is; anything else is sealed again.
		let sealWith = password;
		if (newPasswordProblem(password)) {
			if (newPassword === undefined) throw new NewPasswordNeeded();
			const problem = newPasswordProblem(newPassword);
			if (problem) throw new Error(problem);
			sealWith = newPassword;
		}
		const blob = version === 3 && sealWith === password
			? blobFromBase64(stored)
			: await encryptSeed(seed, sealWith);
		await storeVerified(seed, pubkey, blob, sealWith);

		dropLegacy();
		await scrubWebStorage();
		return { seed, pubkey };
	} catch (e) {
		seed.fill(0);
		throw e;
	}
}

/**
 * Unlocks with the app password. A key an earlier build stored is moved into the vault on the
 * way; if its password is under 12 characters this throws NewPasswordNeeded until `newPassword`
 * is given as well.
 */
export async function unlockWithPassword(password: string, newPassword?: string): Promise<Unlocked> {
	const s = await status();
	if (s.state === 'none') throw new VaultError('NO_VAULT', 'No key is stored on this device');
	if (s.state === 'corrupt') throw new VaultError('CORRUPT', 'The stored key is damaged');
	if (s.state === 'legacy') return openLegacy(password, newPassword);
	const opened = await openVault(password);
	if (opened.pubkey !== s.pubkey) {
		opened.seed.fill(0);
		throw new VaultError('CORRUPT', 'The stored key is not the key of this identity');
	}
	return opened;
}

/** Checks that `password` opens the vault and that the vault holds the key `pubkey`. */
export async function confirmPassword(password: string, pubkey: string): Promise<void> {
	const opened = await openVault(password);
	opened.seed.fill(0);
	if (opened.pubkey !== pubkey) throw new Error('The stored key is not the one that is unlocked.');
}

/**
 * Unlocks with the biometric slot: the system shows its prompt. Fails with a VaultError:
 * CANCELLED changes nothing; INVALIDATED means the phone's biometrics changed, and the slot has
 * been removed, so the password is the way in and biometric unlock can be turned on again.
 */
export async function unlockWithBiometric(): Promise<Unlocked> {
	let out: { pubkey: string; seed: string };
	try {
		out = await SeedVault.unlockBiometric();
	} catch (e) {
		const err = fromPlugin(e);
		if (err instanceof VaultError && err.code === 'INVALIDATED') {
			await SeedVault.removeBiometric().catch(() => {});
		}
		throw err;
	}
	if (!out || typeof out.seed !== 'string' || !SEED_HEX.test(out.seed)) {
		throw new VaultError('CORRUPT', 'The stored key is damaged');
	}
	const seed = hexToBytes(out.seed);
	try {
		checkSeed(seed, out.pubkey);
		const s = await plugin(() => SeedVault.getStatus());
		if (!s.exists || s.corrupt || s.pubkey !== out.pubkey) {
			throw new VaultError('CORRUPT', 'The stored key is not the key of this identity');
		}
	} catch (e) {
		seed.fill(0);
		throw e;
	}
	return { seed, pubkey: out.pubkey };
}

/** Turns biometric unlock on for the unlocked key: the system shows its prompt. */
export async function enrolBiometric(seed: Uint8Array): Promise<void> {
	if (!(seed instanceof Uint8Array) || seed.length !== SEED_LEN) throw new Error('Private key must be 32 bytes');
	const s = await plugin(() => SeedVault.getStatus());
	if (!s.exists) throw new VaultError('NO_VAULT', 'No key is stored on this device');
	if (s.corrupt || getPublicKeyHex(seed) !== s.pubkey) {
		// Not checkSeed: the caller's key is the session's, and is not wiped here.
		throw new VaultError('CORRUPT', 'The stored key is not the key of this identity');
	}
	await plugin(() => SeedVault.enrolBiometric({ seed: bytesToHex(seed) }));
}

export async function removeBiometric(): Promise<void> {
	await plugin(() => SeedVault.removeBiometric());
}

/** Deletes the key from this device: the vault, and anything an earlier build left. */
export async function wipe(): Promise<void> {
	await plugin(() => SeedVault.wipe());
	dropLegacy();
	await scrubWebStorage();
}

// --- Backup files (backup-file.ts): the key's only way out of the app, and one way in ---

/** The text of a backup file for this key, sealed with the backup password. */
export function exportBackup(seed: Uint8Array, backupPassword: string): Promise<string> {
	return createBackupFile(seed, backupPassword);
}

/** Opens a backup file and stores its key under a new app password. */
export async function importBackup(text: string, backupPassword: string, newPassword: string): Promise<Unlocked> {
	const problem = newPasswordProblem(newPassword);
	if (problem) throw new Error(problem);
	await refuseIfStored();
	const opened = await openBackupFile(text, backupPassword);
	try {
		await create(opened.seed, newPassword);
	} catch (e) {
		opened.seed.fill(0);
		throw e;
	}
	return opened;
}

/** Asks where to save, then writes the backup file there. False if the person backed out. */
export async function saveBackupFile(name: string, text: string): Promise<boolean> {
	return (await SeedVault.saveBackupFile({ name, text })).saved === true;
}

/** Asks for a backup file. Null if the person backed out. The text is unchecked. */
export async function pickBackupFile(): Promise<string | null> {
	const picked = await SeedVault.openBackupFile();
	return picked.cancelled || typeof picked.text !== 'string' ? null : picked.text;
}
