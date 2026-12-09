// The app's native plugin (android/.../SeedVaultPlugin.java): the key vault, and saving and
// opening a backup file. vault.ts is the only module that imports this.
//
// The vault is two Android Keystore keys and one file outside every backup (SeedVault.java):
//   - the password slot: the v3 key blob (the key sealed with the app password), encrypted
//     again by a Keystore key so the file is useless off this phone;
//   - the biometric slot, if turned on: the key itself, encrypted by a Keystore key that needs
//     a strong biometric for every use and is destroyed when a fingerprint or face is added.
// Binary values cross the bridge as lowercase hex.
//
// A backup file goes through Android's Storage Access Framework: the person picks the place,
// and the app needs no storage permission. That text is the key sealed with the backup
// password, never the key itself; a file that comes back is read strictly by backup-file.ts.
//
// In a browser (development and the e2e tests) seed-vault.web.ts stands in.

import { registerPlugin } from '@capacitor/core';

/** What a rejected call's `code` may be (SeedVault.CODES). Anything else is an unexpected failure. */
export type VaultErrorCode =
	| 'CANCELLED' | 'LOCKOUT' | 'LOCKOUT_PERMANENT' | 'INVALIDATED'
	| 'NOT_ENROLLED' | 'NO_HARDWARE' | 'NO_VAULT' | 'CORRUPT';

/** Where the Keystore keeps the vault's key. Before Android 12, StrongBox is reported as TEE. */
export type SecurityLevel = 'STRONGBOX' | 'TEE' | 'SOFTWARE' | 'UNKNOWN';

/** Whether a strong biometric can be used on this phone right now. */
export type BiometricAvailability = 'OK' | 'NOT_ENROLLED' | 'NO_HARDWARE';

export interface SeedVaultStatus {
	exists: boolean;
	/** There is a vault file, but it or its Keystore key cannot be read. */
	corrupt: boolean;
	pubkey?: string;
	securityLevel?: SecurityLevel;
	/** The vault has a biometric slot. */
	biometricEnrolled: boolean;
	biometricAvailable: BiometricAvailability;
}

export interface SeedVaultPlugin {
	getStatus(): Promise<SeedVaultStatus>;
	/** Stores the 77-byte v3 blob (hex) for this identity. Refuses to replace another identity's vault. */
	storePasswordBlob(options: { pubkey: string; blob: string }): Promise<void>;
	loadPasswordBlob(): Promise<{ pubkey: string; blob: string }>;
	/** Shows the biometric prompt, then stores the 32-byte key (hex) in the biometric slot. */
	enrolBiometric(options: { seed: string }): Promise<void>;
	/** Shows the biometric prompt, then returns the 32-byte key (hex). */
	unlockBiometric(): Promise<{ pubkey: string; seed: string }>;
	removeBiometric(): Promise<void>;
	/** Deletes both Keystore keys and the file. */
	wipe(): Promise<void>;
	/** Deletes everything the WebView has stored on disk (localStorage and the rest). */
	wipeWebStorage(): Promise<void>;

	/** Asks where to save, then writes the text there. `saved` is false if the person backed out. */
	saveBackupFile(options: { name: string; text: string }): Promise<{ saved: boolean }>;
	/** Asks for a file and returns its text. Refuses a file over 4 KiB or one that is not UTF-8. */
	openBackupFile(): Promise<{ cancelled: boolean; text?: string }>;
}

export const SeedVault = registerPlugin<SeedVaultPlugin>('SeedVault', {
	web: () => import('./seed-vault.web').then(m => new m.SeedVaultWeb())
});
