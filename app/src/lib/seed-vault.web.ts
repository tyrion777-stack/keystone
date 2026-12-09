// SeedVault in a browser, for development and the e2e tests. Not used on the phone.
//
// There is no Keystore here and no biometric. The vault is kept in this page's memory and
// nowhere else: a reload forgets the key. That is on purpose. Nothing a browser can persist is
// a place for a key, so this stand-in persists nothing, and the rule "no key in web storage"
// has no exception.

import { WebPlugin } from '@capacitor/core';
import { BACKUP_FILE_MAX_BYTES } from './backup-file';
import type { SeedVaultPlugin, SeedVaultStatus } from './seed-vault';

const PUBKEY = /^[0-9a-f]{64}$/;
const BLOB = /^03[0-9a-f]{152}$/;

function failure(message: string, code: string): Error {
	return Object.assign(new Error(message), { code });
}

export class SeedVaultWeb extends WebPlugin implements SeedVaultPlugin {
	private vault: { pubkey: string; blob: string } | null = null;

	async getStatus(): Promise<SeedVaultStatus> {
		return {
			exists: this.vault !== null,
			corrupt: false,
			...(this.vault ? { pubkey: this.vault.pubkey, securityLevel: 'SOFTWARE' as const } : {}),
			biometricEnrolled: false,
			biometricAvailable: 'NO_HARDWARE'
		};
	}

	async storePasswordBlob({ pubkey, blob }: { pubkey: string; blob: string }): Promise<void> {
		if (typeof pubkey !== 'string' || !PUBKEY.test(pubkey) || typeof blob !== 'string' || !BLOB.test(blob)) {
			throw new Error('Bad key blob');
		}
		if (this.vault && this.vault.pubkey !== pubkey) throw new Error('A different key is already stored on this device');
		this.vault = { pubkey, blob };
	}

	async loadPasswordBlob(): Promise<{ pubkey: string; blob: string }> {
		if (!this.vault) throw failure('No key is stored on this device', 'NO_VAULT');
		return { ...this.vault };
	}

	async enrolBiometric(): Promise<void> {
		throw failure('Biometric unlock is not available in a browser', 'NO_HARDWARE');
	}

	async unlockBiometric(): Promise<{ pubkey: string; seed: string }> {
		throw failure(this.vault ? 'Biometric unlock is not set up' : 'No key is stored on this device', this.vault ? 'NOT_ENROLLED' : 'NO_VAULT');
	}

	async removeBiometric(): Promise<void> {}

	async wipe(): Promise<void> {
		this.vault = null;
	}

	// The vault above is not in web storage, and what an earlier build left there is removed
	// by vault.ts itself. Nothing else to clear.
	async wipeWebStorage(): Promise<void> {}

	async saveBackupFile({ name, text }: { name: string; text: string }): Promise<{ saved: boolean }> {
		const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
		const a = document.createElement('a');
		a.href = url;
		a.download = name;
		document.body.appendChild(a);
		a.click();
		a.remove();
		setTimeout(() => URL.revokeObjectURL(url), 10_000);
		return { saved: true };
	}

	openBackupFile(): Promise<{ cancelled: boolean; text?: string }> {
		return new Promise((resolve, reject) => {
			const input = document.createElement('input');
			input.type = 'file';
			input.oncancel = () => resolve({ cancelled: true });
			input.onchange = async () => {
				const file = input.files?.[0];
				if (!file) return resolve({ cancelled: true });
				if (file.size > BACKUP_FILE_MAX_BYTES) return reject(new Error('This file is too large to be a Keystone key backup'));
				try {
					const bytes = new Uint8Array(await file.arrayBuffer());
					resolve({ cancelled: false, text: new TextDecoder('utf-8', { fatal: true }).decode(bytes) });
				} catch {
					reject(new Error('This file is not text'));
				}
			};
			input.click();
		});
	}
}
