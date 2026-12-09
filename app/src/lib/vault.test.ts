// vault.ts: the one module that stores or loads the key. The native plugin is replaced here by
// a model of it that keeps the vault in memory and can be told to fail; localStorage is a model
// that records every call, so "deleted unread" can be checked.
//
// The keys and passwords are dummies made for these tests. They protect nothing.

import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { argon2id } from '@noble/hashes/argon2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { getPublicKeyHex } from './crypto';
import { blobToBase64, decryptSeed, encryptSeed } from './key-blob';
import { APP_V2_HEX, FIXTURE_PASSWORD, FIXTURE_SEED } from './key-blob.fixtures';
import { parseBackupFile } from './backup-file';

const SLOW = 240_000;

// One list of everything that happened, in order, across the plugin and localStorage.
const log: string[] = [];

interface Stored { pubkey: string; blob: string; bio?: string }

const native = {
	file: null as Stored | null,
	corrupt: false,
	available: 'OK' as 'OK' | 'NOT_ENROLLED' | 'NO_HARDWARE',
	/** method name → the error its next call rejects with */
	fail: {} as Record<string, { message: string; code?: string }>,
	/** What loadPasswordBlob answers with, when it should differ from what was stored. */
	readBack: null as Stored | null,
	/** What unlockBiometric answers with, when it should differ from what was enrolled. */
	bioAnswer: null as { pubkey: string; seed: string } | null,
	reset() {
		this.file = null; this.corrupt = false; this.available = 'OK';
		this.fail = {}; this.readBack = null; this.bioAnswer = null;
	}
};

function enter(method: string): void {
	log.push(`native.${method}`);
	const f = native.fail[method];
	if (f) {
		delete native.fail[method];
		throw Object.assign(new Error(f.message), f.code ? { code: f.code } : {});
	}
}

vi.mock('./seed-vault', () => ({
	SeedVault: {
		async getStatus() {
			enter('getStatus');
			return {
				exists: native.file !== null || native.corrupt,
				corrupt: native.corrupt,
				...(native.file && !native.corrupt ? { pubkey: native.file.pubkey, securityLevel: 'TEE' } : {}),
				biometricEnrolled: !!native.file?.bio,
				biometricAvailable: native.available
			};
		},
		async storePasswordBlob({ pubkey, blob }: { pubkey: string; blob: string }) {
			enter('storePasswordBlob');
			if (native.file && native.file.pubkey !== pubkey) throw new Error('A different key is already stored');
			native.file = { ...(native.file ?? {}), pubkey, blob };
		},
		async loadPasswordBlob() {
			enter('loadPasswordBlob');
			const f = native.readBack ?? native.file;
			if (!f) throw Object.assign(new Error('No key is stored'), { code: 'NO_VAULT' });
			return { pubkey: f.pubkey, blob: f.blob };
		},
		async enrolBiometric({ seed }: { seed: string }) {
			enter('enrolBiometric');
			if (!native.file) throw Object.assign(new Error('No key is stored'), { code: 'NO_VAULT' });
			native.file.bio = seed;
		},
		async unlockBiometric() {
			enter('unlockBiometric');
			if (native.bioAnswer) return native.bioAnswer;
			if (!native.file?.bio) throw Object.assign(new Error('Not set up'), { code: 'NOT_ENROLLED' });
			return { pubkey: native.file.pubkey, seed: native.file.bio };
		},
		async removeBiometric() {
			enter('removeBiometric');
			if (native.file) delete native.file.bio;
		},
		async wipe() {
			enter('wipe');
			native.file = null; native.corrupt = false;
		},
		async wipeWebStorage() {
			enter('wipeWebStorage');
			store.clear();
		},
		async saveBackupFile() { enter('saveBackupFile'); return { saved: true }; },
		async openBackupFile() { enter('openBackupFile'); return { cancelled: true }; }
	}
}));

// localStorage, with every call in the log.
const store = new Map<string, string>();
vi.stubGlobal('localStorage', {
	getItem(k: string) { log.push(`ls.get ${k}`); return store.has(k) ? store.get(k)! : null; },
	setItem(k: string, v: string) { log.push(`ls.set ${k}`); store.set(k, String(v)); },
	removeItem(k: string) { log.push(`ls.remove ${k}`); store.delete(k); },
	clear() { log.push('ls.clear'); store.clear(); },
	key(i: number) { return [...store.keys()][i] ?? null; },
	get length() { return store.size; }
});

const vault = await import('./vault');

const SEED = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 ^ i);
const PUBKEY = getPublicKeyHex(SEED);
const OTHER_SEED = Uint8Array.from({ length: 32 }, (_, i) => 0x51 ^ i);
const PASSWORD = 'dummy vault password';
const PINS = JSON.stringify({ 'https://desk.example.com': { key: 'aa'.repeat(32) } });
const FIXTURE_PUBKEY = getPublicKeyHex(FIXTURE_SEED);

// A v3 blob of SEED under PASSWORD, made once: each Argon2id run costs seconds.
let sealed: Uint8Array;
// What the app wrote before v3, under a password that is too short for a new key.
const SHORT_PASSWORD = 'eight ch';
let shortV2Hex: string;

beforeAll(async () => {
	sealed = await encryptSeed(SEED, PASSWORD);
	const salt = new Uint8Array(16).fill(7);
	const nonce = new Uint8Array(12).fill(9);
	const key = argon2id(new TextEncoder().encode(SHORT_PASSWORD), salt, { m: 32768, t: 3, p: 1, dkLen: 32 });
	shortV2Hex = '02' + bytesToHex(salt) + bytesToHex(nonce) + bytesToHex(gcm(key, nonce).encrypt(FIXTURE_SEED));
}, SLOW);

beforeEach(() => {
	native.reset();
	store.clear();
	log.length = 0;
});

const haveVault = (bio = false) => {
	native.file = { pubkey: PUBKEY, blob: bytesToHex(sealed), ...(bio ? { bio: bytesToHex(SEED) } : {}) };
};
const haveLegacy = (blob: string, pubkey: string | null) => {
	store.set('ks_encrypted_seed', blob);
	if (pubkey !== null) store.set('ks_pubkey_hex', pubkey);
	store.set('ks_service_pins', PINS);
};
const calls = (prefix: string) => log.filter(l => l.startsWith(prefix));
async function failure(p: Promise<unknown>): Promise<Error & { code?: string }> {
	try {
		await p;
	} catch (e) {
		return e as Error & { code?: string };
	}
	throw new Error('expected a failure');
}

describe('status', () => {
	it('says there is no key, a key an earlier build left, or a vault', async () => {
		expect((await vault.status()).state).toBe('none');

		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		expect(await vault.status()).toMatchObject({ state: 'legacy', pubkey: FIXTURE_PUBKEY, biometricEnrolled: false });

		store.clear();
		haveVault(true);
		expect(await vault.status()).toMatchObject({
			state: 'vault', pubkey: PUBKEY, biometricEnrolled: true, biometricAvailable: 'OK', securityLevel: 'TEE'
		});

		native.corrupt = true;
		expect((await vault.status()).state).toBe('corrupt');
	});

	it('anti-rollback: once a vault exists, a blob in localStorage is deleted without being read', async () => {
		haveVault();
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		expect(await vault.status()).toMatchObject({ state: 'vault', pubkey: PUBKEY });
		expect(store.has('ks_encrypted_seed')).toBe(false);
		expect(store.has('ks_pubkey_hex')).toBe(false);
		expect(calls('ls.get ks_encrypted_seed')).toEqual([]);
		expect(store.get('ks_service_pins')).toBe(PINS);
	});
});

describe('create', () => {
	it('puts a v3 blob under the new password in the password slot, and reads it back', async () => {
		const pubkey = await vault.create(SEED.slice(), PASSWORD);
		expect(pubkey).toBe(PUBKEY);
		expect(native.file?.pubkey).toBe(PUBKEY);
		const blob = hexToBytes(native.file!.blob);
		expect(blob.length).toBe(77);
		expect(blob[0]).toBe(0x03);
		expect(bytesToHex(await decryptSeed(blob, PASSWORD))).toBe(bytesToHex(SEED));
		expect(native.file!.bio).toBeUndefined();
		expect(log.indexOf('native.loadPasswordBlob')).toBeGreaterThan(log.indexOf('native.storePasswordBlob'));
		// Nothing of it in web storage.
		expect(calls('ls.set')).toEqual([]);
	}, SLOW);

	it('refuses a password under 12 code points, and stores nothing', async () => {
		expect((await failure(vault.create(SEED.slice(), 'elevenchars'))).message).toMatch(/at least 12/);
		expect((await failure(vault.create(SEED.slice(), '😀'.repeat(11)))).message).toMatch(/at least 12/);
		expect(native.file).toBeNull();
		expect(calls('native.storePasswordBlob')).toEqual([]);
	});

	it('refuses a key that is not 32 bytes', async () => {
		await failure(vault.create(new Uint8Array(31), PASSWORD));
		await failure(vault.create(new Uint8Array(64), PASSWORD));
		await failure(vault.create('aa'.repeat(32) as unknown as Uint8Array, PASSWORD));
		expect(native.file).toBeNull();
	});

	it('refuses to replace a vault that exists', async () => {
		haveVault();
		const before = native.file!.blob;
		expect((await failure(vault.create(OTHER_SEED.slice(), PASSWORD))).message).toMatch(/already/);
		expect(native.file).toMatchObject({ pubkey: PUBKEY, blob: before });
		expect(log.filter(l => l === 'native.wipe')).toEqual([]);
	});

	it('a vault that does not read back is taken away again', async () => {
		native.readBack = { pubkey: PUBKEY, blob: bytesToHex(sealed).replace(/..$/, '00') };
		await failure(vault.create(SEED.slice(), PASSWORD));
		expect(native.file).toBeNull();
		expect(log.filter(l => l === 'native.wipe')).toEqual(['native.wipe']);
	}, SLOW);
});

describe('unlock with the password', () => {
	it('opens the vault', async () => {
		haveVault();
		const opened = await vault.unlockWithPassword(PASSWORD);
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(SEED));
		expect(opened.pubkey).toBe(PUBKEY);
	}, SLOW);

	it('refuses a wrong password', async () => {
		haveVault();
		expect((await failure(vault.unlockWithPassword('not the password'))).message).toMatch(/Wrong password/);
	}, SLOW);

	it('refuses a key that is not the one the vault names', async () => {
		haveVault();
		native.file!.pubkey = getPublicKeyHex(OTHER_SEED);
		const e = await failure(vault.unlockWithPassword(PASSWORD));
		expect(e.code).toBe('CORRUPT');
	}, SLOW);

	it('refuses a blob that is not v3', async () => {
		haveVault();
		native.file!.blob = '02' + native.file!.blob.slice(2);
		expect((await failure(vault.unlockWithPassword(PASSWORD))).code).toBe('CORRUPT');
		native.file!.blob = 'zz';
		expect((await failure(vault.unlockWithPassword(PASSWORD))).code).toBe('CORRUPT');
	});

	it('says NO_VAULT when there is none', async () => {
		expect((await failure(vault.unlockWithPassword(PASSWORD))).code).toBe('NO_VAULT');
	});

	it('anti-rollback: with a vault, the password of a blob left in localStorage opens nothing', async () => {
		haveVault();
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		expect((await failure(vault.unlockWithPassword(FIXTURE_PASSWORD))).message).toMatch(/Wrong password/);
		expect(store.has('ks_encrypted_seed')).toBe(false);
		expect(calls('ls.get ks_encrypted_seed')).toEqual([]);
		expect(native.file?.pubkey).toBe(PUBKEY);
	}, SLOW);
});

describe('migration from localStorage', () => {
	it('moves a v2 key into the vault as v3, and only then deletes it and clears web storage', async () => {
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		const opened = await vault.unlockWithPassword(FIXTURE_PASSWORD);
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(FIXTURE_SEED));
		expect(opened.pubkey).toBe(FIXTURE_PUBKEY);

		expect(native.file?.pubkey).toBe(FIXTURE_PUBKEY);
		const blob = hexToBytes(native.file!.blob);
		expect(blob[0]).toBe(0x03);
		expect(bytesToHex(await decryptSeed(blob, FIXTURE_PASSWORD))).toBe(bytesToHex(FIXTURE_SEED));

		expect(store.has('ks_encrypted_seed')).toBe(false);
		expect(store.has('ks_pubkey_hex')).toBe(false);
		expect(store.get('ks_service_pins')).toBe(PINS);

		// The order: store, read back, delete the old keys, clear web storage, pins back.
		const order = ['native.storePasswordBlob', 'native.loadPasswordBlob', 'ls.remove ks_encrypted_seed',
			'ls.remove ks_pubkey_hex', 'native.wipeWebStorage', 'ls.set ks_service_pins'].map(l => log.indexOf(l));
		expect(order.every(i => i >= 0)).toBe(true);
		expect([...order].sort((a, b) => a - b)).toEqual(order);
		expect((await vault.status()).state).toBe('vault');
	}, SLOW);

	it('moves a v3 key as it is', async () => {
		haveLegacy(blobToBase64(sealed), PUBKEY);
		const opened = await vault.unlockWithPassword(PASSWORD);
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(SEED));
		expect(native.file).toEqual({ pubkey: PUBKEY, blob: bytesToHex(sealed) });
		expect(store.has('ks_encrypted_seed')).toBe(false);
		expect(store.get('ks_service_pins')).toBe(PINS);
	}, SLOW);

	it('a wrong password changes nothing', async () => {
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		expect((await failure(vault.unlockWithPassword('not the password'))).message).toMatch(/Wrong password/);
		expect(store.get('ks_encrypted_seed')).toBe(APP_V2_HEX);
		expect(store.get('ks_pubkey_hex')).toBe(FIXTURE_PUBKEY);
		expect(native.file).toBeNull();
		expect(calls('native.storePasswordBlob')).toEqual([]);
		expect(calls('native.wipeWebStorage')).toEqual([]);
	}, SLOW);

	it('if the vault cannot be written, the old key stays and nothing is cleared', async () => {
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		native.fail.storePasswordBlob = { message: 'disk full' };
		await failure(vault.unlockWithPassword(FIXTURE_PASSWORD));
		expect(store.get('ks_encrypted_seed')).toBe(APP_V2_HEX);
		expect(store.get('ks_pubkey_hex')).toBe(FIXTURE_PUBKEY);
		expect(store.get('ks_service_pins')).toBe(PINS);
		expect(native.file).toBeNull();
		expect(calls('native.wipeWebStorage')).toEqual([]);
		expect(calls('ls.remove')).toEqual([]);
		expect((await vault.status()).state).toBe('legacy');
	}, SLOW);

	it('if the vault does not read back, the old key stays and the vault is taken away', async () => {
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		native.readBack = { pubkey: FIXTURE_PUBKEY, blob: bytesToHex(sealed) }; // another key's blob
		await failure(vault.unlockWithPassword(FIXTURE_PASSWORD));
		expect(store.get('ks_encrypted_seed')).toBe(APP_V2_HEX);
		expect(store.get('ks_pubkey_hex')).toBe(FIXTURE_PUBKEY);
		expect(native.file).toBeNull();
		expect(calls('native.wipeWebStorage')).toEqual([]);
		expect(calls('ls.remove')).toEqual([]);

		native.readBack = null;
		native.fail.loadPasswordBlob = { message: 'read failed' };
		await failure(vault.unlockWithPassword(FIXTURE_PASSWORD));
		expect(store.get('ks_encrypted_seed')).toBe(APP_V2_HEX);
		expect(native.file).toBeNull();
		expect(calls('ls.remove')).toEqual([]);
	}, SLOW);

	it('refuses an old key that is not the one stored beside it', async () => {
		haveLegacy(APP_V2_HEX, PUBKEY);
		expect((await failure(vault.unlockWithPassword(FIXTURE_PASSWORD))).code).toBe('CORRUPT');
		expect(store.get('ks_encrypted_seed')).toBe(APP_V2_HEX);
		expect(native.file).toBeNull();
	}, SLOW);

	it('an old password under 12 characters opens the old key but needs a new one for the vault', async () => {
		haveLegacy(shortV2Hex, FIXTURE_PUBKEY);
		const e = await failure(vault.unlockWithPassword(SHORT_PASSWORD));
		expect(e).toBeInstanceOf(vault.NewPasswordNeeded);
		expect(store.get('ks_encrypted_seed')).toBe(shortV2Hex);
		expect(native.file).toBeNull();

		expect((await failure(vault.unlockWithPassword(SHORT_PASSWORD, 'elevenchars'))).message).toMatch(/at least 12/);
		expect(store.get('ks_encrypted_seed')).toBe(shortV2Hex);
		expect(native.file).toBeNull();

		const opened = await vault.unlockWithPassword(SHORT_PASSWORD, PASSWORD);
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(FIXTURE_SEED));
		expect(bytesToHex(await decryptSeed(hexToBytes(native.file!.blob), PASSWORD))).toBe(bytesToHex(FIXTURE_SEED));
		await failure(decryptSeed(hexToBytes(native.file!.blob), SHORT_PASSWORD));
		expect(store.has('ks_encrypted_seed')).toBe(false);
	}, SLOW);
});

describe('biometric', () => {
	it('unlocks with the key the vault names', async () => {
		haveVault(true);
		const opened = await vault.unlockWithBiometric();
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(SEED));
		expect(opened.pubkey).toBe(PUBKEY);
	});

	it('INVALIDATED: the biometric slot is removed, and the password still opens the vault', async () => {
		haveVault(true);
		native.fail.unlockBiometric = { message: 'Biometrics changed', code: 'INVALIDATED' };
		const e = await failure(vault.unlockWithBiometric());
		expect(e).toBeInstanceOf(vault.VaultError);
		expect(e.code).toBe('INVALIDATED');
		expect(calls('native.removeBiometric')).toEqual(['native.removeBiometric']);
		expect((await vault.status()).biometricEnrolled).toBe(false);
		expect(bytesToHex((await vault.unlockWithPassword(PASSWORD)).seed)).toBe(bytesToHex(SEED));
	}, SLOW);

	it('CANCELLED changes nothing', async () => {
		haveVault(true);
		const before = JSON.stringify(native.file);
		native.fail.unlockBiometric = { message: 'Cancelled', code: 'CANCELLED' };
		expect((await failure(vault.unlockWithBiometric())).code).toBe('CANCELLED');
		expect(JSON.stringify(native.file)).toBe(before);
		expect(log).toEqual(['native.unlockBiometric']);
	});

	for (const code of ['LOCKOUT', 'LOCKOUT_PERMANENT', 'NOT_ENROLLED', 'NO_HARDWARE', 'NO_VAULT', 'CORRUPT']) {
		it(`${code} is passed on, and the slot is kept`, async () => {
			haveVault(true);
			native.fail.unlockBiometric = { message: 'x', code };
			expect((await failure(vault.unlockWithBiometric())).code).toBe(code);
			expect(native.file?.bio).toBe(bytesToHex(SEED));
			expect(calls('native.removeBiometric')).toEqual([]);
		});
	}

	it('an error with no known code is not a vault error', async () => {
		haveVault(true);
		native.fail.unlockBiometric = { message: 'x', code: 'SOMETHING_ELSE' };
		const e = await failure(vault.unlockWithBiometric());
		expect(e).not.toBeInstanceOf(vault.VaultError);
	});

	it('refuses a seed that is not 32 bytes', async () => {
		haveVault(true);
		for (const seed of ['', 'aa'.repeat(31), 'aa'.repeat(33), 'AA'.repeat(32), 'zz'.repeat(32)]) {
			native.bioAnswer = { pubkey: PUBKEY, seed };
			expect((await failure(vault.unlockWithBiometric())).code, seed).toBe('CORRUPT');
		}
		native.bioAnswer = { pubkey: PUBKEY, seed: 5 as unknown as string };
		expect((await failure(vault.unlockWithBiometric())).code).toBe('CORRUPT');
	});

	it('refuses a seed that is not the key the vault names', async () => {
		haveVault(true);
		native.bioAnswer = { pubkey: PUBKEY, seed: bytesToHex(OTHER_SEED) };
		expect((await failure(vault.unlockWithBiometric())).code).toBe('CORRUPT');
		// The plugin naming the other key as well does not help: the vault's status names PUBKEY.
		native.bioAnswer = { pubkey: getPublicKeyHex(OTHER_SEED), seed: bytesToHex(OTHER_SEED) };
		expect((await failure(vault.unlockWithBiometric())).code).toBe('CORRUPT');
	});

	it('enrols only the key the vault names', async () => {
		haveVault();
		expect((await failure(vault.enrolBiometric(OTHER_SEED.slice()))).code).toBe('CORRUPT');
		await failure(vault.enrolBiometric(new Uint8Array(16)));
		expect(calls('native.enrolBiometric')).toEqual([]);

		await vault.enrolBiometric(SEED.slice());
		expect(native.file?.bio).toBe(bytesToHex(SEED));
		expect((await vault.status()).biometricEnrolled).toBe(true);
	});

	it('a cancelled enrolment is reported as CANCELLED', async () => {
		haveVault();
		native.fail.enrolBiometric = { message: 'Cancelled', code: 'CANCELLED' };
		expect((await failure(vault.enrolBiometric(SEED.slice()))).code).toBe('CANCELLED');
		expect(native.file?.bio).toBeUndefined();
	});

	it('removes the biometric slot and keeps the password slot', async () => {
		haveVault(true);
		await vault.removeBiometric();
		expect(native.file).toEqual({ pubkey: PUBKEY, blob: bytesToHex(sealed) });
	});
});

describe('wipe', () => {
	it('deletes the vault and anything an earlier build left, and keeps the pins', async () => {
		haveVault(true);
		haveLegacy(APP_V2_HEX, FIXTURE_PUBKEY);
		await vault.wipe();
		expect(native.file).toBeNull();
		expect(log.filter(l => l === 'native.wipe')).toEqual(['native.wipe']);
		expect(calls('native.wipeWebStorage')).toEqual(['native.wipeWebStorage']);
		expect(store.has('ks_encrypted_seed')).toBe(false);
		expect(store.has('ks_pubkey_hex')).toBe(false);
		expect(store.get('ks_service_pins')).toBe(PINS);
		expect(calls('ls.get ks_encrypted_seed')).toEqual([]);
		expect((await vault.status()).state).toBe('none');
	});

	it('if the vault cannot be deleted, it says so', async () => {
		haveVault();
		native.fail.wipe = { message: 'could not delete' };
		await failure(vault.wipe());
		expect(native.file).not.toBeNull();
	});
});

describe('backup', () => {
	it('confirms the app password against the unlocked key', async () => {
		haveVault();
		await vault.confirmPassword(PASSWORD, PUBKEY);
		expect((await failure(vault.confirmPassword('not the password', PUBKEY))).message).toMatch(/Wrong password/);
		await failure(vault.confirmPassword(PASSWORD, getPublicKeyHex(OTHER_SEED)));
	}, SLOW);

	it('exports a backup file sealed with its own password, and imports it into an empty vault', async () => {
		const text = await vault.exportBackup(SEED.slice(), 'dummy backup password');
		const parsed = parseBackupFile(text);
		expect(parsed.pubkey).toBe(PUBKEY);
		expect(bytesToHex(await decryptSeed(parsed.blob, 'dummy backup password'))).toBe(bytesToHex(SEED));

		expect((await failure(vault.importBackup(text, 'not the backup password', PASSWORD))).message).toMatch(/Wrong password/);
		expect(native.file).toBeNull();
		expect((await failure(vault.importBackup(text, 'dummy backup password', 'short'))).message).toMatch(/at least 12/);
		expect(native.file).toBeNull();

		const opened = await vault.importBackup(text, 'dummy backup password', 'another dummy password');
		expect(opened.pubkey).toBe(PUBKEY);
		expect(bytesToHex(opened.seed)).toBe(bytesToHex(SEED));
		expect(native.file?.pubkey).toBe(PUBKEY);
		expect(bytesToHex(await decryptSeed(hexToBytes(native.file!.blob), 'another dummy password'))).toBe(bytesToHex(SEED));
	}, SLOW);
});
