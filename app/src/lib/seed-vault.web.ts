// SeedVault in a browser: a download, and a file input. Not used on the phone.

import { WebPlugin } from '@capacitor/core';
import { BACKUP_FILE_MAX_BYTES } from './backup-file';
import type { SeedVaultPlugin } from './seed-vault';

export class SeedVaultWeb extends WebPlugin implements SeedVaultPlugin {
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
