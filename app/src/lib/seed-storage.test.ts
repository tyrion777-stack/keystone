// Where the key may be stored, checked by reading the source. The key is stored and loaded by
// vault.ts through the native plugin and by nothing else: no screen, and no web storage.
import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const src = fileURLToPath(new URL('..', import.meta.url));

function files(dir: string): string[] {
	return readdirSync(dir).flatMap(name => {
		const p = join(dir, name);
		return statSync(p).isDirectory() ? files(p) : /\.(ts|js|svelte)$/.test(name) ? [p] : [];
	});
}

// Comments say what the code must not do, in the words this test looks for.
const code = (f: string) => readFileSync(f, 'utf8')
	.replace(/\/\*[\s\S]*?\*\//g, '')
	.replace(/<!--[\s\S]*?-->/g, '')
	.replace(/^\s*\/\/.*$/gm, '')
	.replace(/\s\/\/ .*$/gm, '');

const shipped = files(src).filter(f => !/\.test\.ts$/.test(f) && !/\.fixtures\.ts$/.test(f));
const rel = (f: string) => relative(src, f);
const using = (re: RegExp) => shipped.filter(f => re.test(code(f))).map(rel).sort();

const IMPORT_OF = (module: string) => new RegExp(`(?:from|import)\\s*\\(?\\s*['"][^'"]*\\/${module}(?:\\.ts|\\.js)?['"]`);

describe('where the key is stored', () => {
	it('finds the files it is meant to read', () => {
		expect(shipped.length).toBeGreaterThan(15);
		expect(shipped.map(rel)).toContain('lib/vault.ts');
		expect(shipped.map(rel)).toContain('lib/seed-vault.ts');
		expect(shipped.map(rel)).toContain('routes/unlock/+page.svelte');
	});

	it('only vault.ts talks to the native plugin', () => {
		// seed-vault.web.ts is the plugin itself in a browser; it imports the interface.
		expect(using(IMPORT_OF('seed-vault'))).toEqual(['lib/seed-vault.web.ts', 'lib/vault.ts']);
		expect(using(/\bSeedVault\s*\./)).toEqual(['lib/vault.ts']);
		expect(using(/registerPlugin/)).toEqual(['lib/seed-vault.ts']);
	});

	it('nothing uses sessionStorage, indexedDB, cookies or the cache', () => {
		expect(using(/\bsessionStorage\b|\bindexedDB\b|\bIDBFactory\b|document\s*\.\s*cookie|\bcaches\s*\.|\bcookieStore\b/)).toEqual([]);
	});

	it('localStorage is written by storage.ts alone, and only for the pins', () => {
		expect(using(/\blocalStorage\b/)).toEqual(['lib/storage.ts', 'lib/vault.ts']);
		expect(using(/\bsetItem\b/)).toEqual(['lib/storage.ts']);
		// No other way in: localStorage.x = …, localStorage['x'] = …, or the Storage prototype.
		expect(using(/\blocalStorage\s*(\[|\.(?!getItem\b|setItem\b|removeItem\b))|\bStorage\s*\.\s*prototype\b/)).toEqual([]);

		const storage = code(join(src, 'lib/storage.ts'));
		const writes = [...storage.matchAll(/setItem\s*\(\s*([^,]+),/g)].map(m => m[1].trim());
		expect(writes).toEqual(['KEY_PINS']);
		expect(storage).toMatch(/const KEY_PINS\s*=\s*'ks_service_pins'/);
		expect(storage).not.toMatch(/seed|pubkey|blob/i);
	});

	it('vault.ts reads localStorage only to move out what an earlier build left', () => {
		const vault = code(join(src, 'lib/vault.ts'));
		const uses = [...vault.matchAll(/localStorage\s*\.\s*(\w+)\s*\(\s*([^),]+)/g)].map(m => `${m[1]} ${m[2].trim()}`);
		expect(uses.length).toBeGreaterThan(0);
		for (const use of uses) expect(use).toMatch(/^(getItem|removeItem) LEGACY_(SEED|PUBKEY)$/);
		expect(vault).toMatch(/const LEGACY_SEED\s*=\s*'ks_encrypted_seed'/);
		expect(vault).toMatch(/const LEGACY_PUBKEY\s*=\s*'ks_pubkey_hex'/);
	});

	it('no screen imports the key blob code or the plugin: the key goes through vault.ts', () => {
		const routes = shipped.filter(f => rel(f).startsWith('routes/'));
		expect(routes.length).toBeGreaterThan(5);
		for (const f of routes) {
			const text = code(f);
			expect(IMPORT_OF('key-blob').test(text), rel(f)).toBe(false);
			expect(/key-blob/.test(text), rel(f)).toBe(false);
			expect(IMPORT_OF('seed-vault').test(text), rel(f)).toBe(false);
			expect(/\b(encryptSeed|decryptSeed|openStoredSeed|decryptLegacyAppV2)\b/.test(text), rel(f)).toBe(false);
		}
	});

	it('the key blob code is used by vault.ts and the backup file, and by nothing else', () => {
		expect(using(/\b(encryptSeed|decryptSeed|openStoredSeed|decryptLegacyAppV2)\s*\(/))
			.toEqual(['lib/backup-file.ts', 'lib/key-blob.ts', 'lib/vault.ts']);
	});

	it('the browser stand-in for the plugin keeps the vault in memory only', () => {
		const web = code(join(src, 'lib/seed-vault.web.ts'));
		expect(web).not.toMatch(/\blocalStorage\s*\.\s*(setItem|getItem)\b|sessionStorage|indexedDB/);
	});
});
