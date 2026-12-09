import { describe, expect, it } from 'vitest';
import {
	MIN_PASSWORD_CODE_POINTS,
	newPasswordProblem,
	passwordStrength,
} from './password-strength';

describe('newPasswordProblem', () => {
	it('requires at least 12 characters', () => {
		expect(MIN_PASSWORD_CODE_POINTS).toBe(12);
		expect(newPasswordProblem('')).toMatch(/required/i);
		expect(newPasswordProblem('a'.repeat(11))).toMatch(/at least 12/);
		expect(newPasswordProblem('a'.repeat(12))).toBeNull();
	});

	it('counts Unicode code points, not UTF-16 units', () => {
		// Each of these is one code point but two UTF-16 units: 11 of them is 22 units.
		expect(newPasswordProblem('\u{1F511}'.repeat(11))).toMatch(/at least 12/);
		expect(newPasswordProblem('\u{1F511}'.repeat(12))).toBeNull();
		// "é" written as e + combining accent is two code points; nothing is normalised away.
		expect(newPasswordProblem('é'.repeat(6))).toBeNull();
		expect(newPasswordProblem('é'.repeat(6))).toMatch(/at least 12/);
	});

	it('refuses anything that is not a string', () => {
		expect(newPasswordProblem(undefined)).toMatch(/required/i);
		expect(newPasswordProblem(123456789012345)).toMatch(/required/i);
		expect(newPasswordProblem(['a'.repeat(12)])).toMatch(/required/i);
	});
});

describe('passwordStrength', () => {
	it('calls anything under the minimum too short', () => {
		const s = passwordStrength('Xy7!');
		expect(s.score).toBe(0);
		expect(s.label).toMatch(/too short/i);
		expect(passwordStrength('').score).toBe(0);
	});

	it('rates repeats, runs and common words as weak even at 12 characters', () => {
		for (const pw of ['aaaaaaaaaaaa', 'abcdefghijkl', '123456789012', 'password1234', 'qwertyqwerty']) {
			expect(passwordStrength(pw).score, pw).toBeLessThanOrEqual(1);
		}
	});

	it('rates long passphrases and long mixed passwords as strong', () => {
		expect(passwordStrength('correct horse battery staple').score).toBeGreaterThanOrEqual(3);
		expect(passwordStrength('fT9#qL2@wZ5!vB8$').score).toBe(4);
	});

	it('never drops when a fresh character is added', () => {
		let pw = 'Kp3vQ8mZ2rT7';
		let last = passwordStrength(pw).bits;
		for (const c of 'x!9Gw#') {
			pw += c;
			const bits = passwordStrength(pw).bits;
			expect(bits).toBeGreaterThan(last);
			last = bits;
		}
	});

	it('labels every score', () => {
		const labels = new Set(
			['short', 'aaaaaaaaaaaa', 'kp3vq8mz2rt7', 'Kp3vQ8mZ2rT7x', 'fT9#qL2@wZ5!vB8$'].map(
			  p => passwordStrength(p).label,
			),
		);
		expect(labels.size).toBeGreaterThanOrEqual(4);
	});
});

// The app and the extension ask the same of a new password. This file and
// extension/src/password-strength.ts differ only in indentation.
describe('the rule shared with the extension', () => {
	it('is the same code', async () => {
		const { readFileSync } = await import('node:fs');
		const { fileURLToPath } = await import('node:url');
		const read = (rel: string) =>
			readFileSync(fileURLToPath(new URL(rel, import.meta.url)), 'utf8').replace(/[ \t]+/g, '');
		expect(read('./password-strength.ts')).toBe(read('../../../extension/src/password-strength.ts'));
	});
});
