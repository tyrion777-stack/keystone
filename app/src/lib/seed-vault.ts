// The app's native plugin (android/.../SeedVaultPlugin.java). For now it only saves and opens a
// backup file through Android's Storage Access Framework: the person picks the place, and the
// app needs no storage permission. In a browser (development and the e2e tests) the same two
// calls are a download and a file input (seed-vault.web.ts).
//
// What goes through here is the backup file's text: the key sealed with the backup password,
// never the key itself. What comes back is a file from outside the app: backup-file.ts reads it
// strictly.

import { registerPlugin } from '@capacitor/core';

export interface SeedVaultPlugin {
	/** Asks where to save, then writes the text there. `saved` is false if the person backed out. */
	saveBackupFile(options: { name: string; text: string }): Promise<{ saved: boolean }>;
	/** Asks for a file and returns its text. Refuses a file over 4 KiB or one that is not UTF-8. */
	openBackupFile(): Promise<{ cancelled: boolean; text?: string }>;
}

export const SeedVault = registerPlugin<SeedVaultPlugin>('SeedVault', {
	web: () => import('./seed-vault.web').then(m => new m.SeedVaultWeb())
});
