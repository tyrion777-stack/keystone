// The unlocked key lives in session.svelte.ts and nowhere else. Locking must wipe the bytes, and
// the session must lock by itself: 60 seconds after the app goes to the background, and after
// 5 minutes with no touch or key.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { IDLE_LOCK_MS, PAUSE_GRACE_MS, session } from './session.svelte';

const PUBKEY = 'ab'.repeat(32);
const seed = () => Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const zero = (bytes: Uint8Array) => bytes.every(b => b === 0);

beforeEach(() => {
	vi.useFakeTimers();
	vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
});

afterEach(() => {
	session.lock();
	vi.useRealTimers();
});

describe('lock', () => {
	it('zeroes the seed it held', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		expect(session.locked).toBe(false);
		expect(session.seed).toBe(s);
		expect(session.pubkey).toBe(PUBKEY);

		session.lock();
		expect(zero(s)).toBe(true);
		expect(session.seed).toBeNull();
		expect(session.pubkey).toBeNull();
		expect(session.locked).toBe(true);
	});

	it('unlocking again zeroes the seed that was held before', () => {
		const first = seed();
		const second = seed();
		session.unlock(first, PUBKEY);
		session.unlock(second, PUBKEY);
		expect(zero(first)).toBe(true);
		expect(zero(second)).toBe(false);
		expect(session.seed).toBe(second);
	});

	it('refuses a seed that is not 32 bytes', () => {
		expect(() => session.unlock(new Uint8Array(31), PUBKEY)).toThrow();
		expect(session.locked).toBe(true);
	});
});

describe('auto-lock', () => {
	it('the limits are 60 seconds in the background and 5 minutes idle', () => {
		expect(PAUSE_GRACE_MS).toBe(60_000);
		expect(IDLE_LOCK_MS).toBe(300_000);
	});

	it('locks and zeroes 60 seconds after the app is paused', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		session.paused();
		vi.advanceTimersByTime(PAUSE_GRACE_MS - 1);
		expect(session.locked).toBe(false);
		vi.advanceTimersByTime(1);
		expect(session.locked).toBe(true);
		expect(zero(s)).toBe(true);
	});

	it('coming back within the grace keeps it unlocked', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		session.paused();
		vi.advanceTimersByTime(PAUSE_GRACE_MS - 1000);
		session.resumed();
		vi.advanceTimersByTime(PAUSE_GRACE_MS);
		expect(session.locked).toBe(false);
		expect(zero(s)).toBe(false);
	});

	it('locks on resume if the timer never ran while the app was in the background', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		session.paused();
		// The system froze the page: the clock moved, no timer fired.
		vi.setSystemTime(Date.now() + PAUSE_GRACE_MS);
		expect(session.locked).toBe(false);
		session.resumed();
		expect(session.locked).toBe(true);
		expect(zero(s)).toBe(true);
	});

	it('locks on resume if the clock went backwards', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		session.paused();
		vi.setSystemTime(Date.now() - 5000);
		session.resumed();
		expect(session.locked).toBe(true);
		expect(zero(s)).toBe(true);
	});

	it('locks after 5 minutes with no activity', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		vi.advanceTimersByTime(IDLE_LOCK_MS - 1);
		expect(session.locked).toBe(false);
		vi.advanceTimersByTime(1);
		expect(session.locked).toBe(true);
		expect(zero(s)).toBe(true);
	});

	it('activity starts the 5 minutes again', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		vi.advanceTimersByTime(IDLE_LOCK_MS - 1000);
		session.activity();
		vi.advanceTimersByTime(IDLE_LOCK_MS - 1);
		expect(session.locked).toBe(false);
		vi.advanceTimersByTime(1);
		expect(session.locked).toBe(true);
	});

	it('activity after the 5 minutes locks, even if no timer ran', () => {
		const s = seed();
		session.unlock(s, PUBKEY);
		vi.setSystemTime(Date.now() + IDLE_LOCK_MS);
		session.activity();
		expect(session.locked).toBe(true);
		expect(zero(s)).toBe(true);
	});

	it('a lock leaves no timer that would lock the next session early', () => {
		session.unlock(seed(), PUBKEY);
		vi.advanceTimersByTime(IDLE_LOCK_MS - 1000);
		session.paused();
		session.lock();
		const next = seed();
		session.unlock(next, PUBKEY);
		vi.advanceTimersByTime(IDLE_LOCK_MS - 1);
		expect(session.locked).toBe(false);
		expect(zero(next)).toBe(false);
	});
});
