// Only one module may sign: requests.ts, through signApproved(), after keystone-core has checked
// the request. No screen may reach a signer, so a screen bug cannot sign something unchecked.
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

// The signers, and anything that could sign directly.
const SIGNER = /\b(signMessage|signBareChallengeLegacy)\b|@noble\/curves|\.sign\s*\(/;

describe('who can sign', () => {
	it('no file under src/routes imports or calls a signer', () => {
		const routes = files(join(src, 'routes'));
		expect(routes.length).toBeGreaterThan(3);
		for (const f of routes) {
			expect(SIGNER.test(readFileSync(f, 'utf8')), relative(src, f)).toBe(false);
		}
	});

	it('in src/lib, only crypto.ts (which defines them) and requests.ts use the signers', () => {
		const lib = files(join(src, 'lib')).filter(f => !/\.test\.ts$/.test(f));
		const users = lib.filter(f => /\b(signMessage|signBareChallengeLegacy)\b/.test(readFileSync(f, 'utf8')));
		expect(users.map(f => relative(src, f)).sort()).toEqual(['lib/crypto.ts', 'lib/requests.ts']);
	});
});
