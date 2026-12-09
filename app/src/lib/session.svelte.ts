// The unlocked key, in memory only: never written to storage. vault.ts puts it here; lock()
// wipes the bytes.
//
// The session locks by itself:
//   - 60 seconds after the app goes to the background (long enough to pick a file or answer a
//     prompt of the system, short enough that a phone left on a table is locked);
//   - after 5 minutes with no touch and no key press.
// The layout reports pause, resume and activity. Timers may not run while the app is in the
// background, so the clock is checked again on resume and on activity; a clock that went
// backwards counts as expired.

export const PAUSE_GRACE_MS = 60_000;
export const IDLE_LOCK_MS = 5 * 60_000;

let _seed:   Uint8Array | null = $state(null);
let _pubkey: string | null     = $state(null);

let lastActivity = 0;
let pausedAt: number | null = null;
let idleTimer: ReturnType<typeof setTimeout> | null = null;
let pauseTimer: ReturnType<typeof setTimeout> | null = null;

function clearTimers() {
	if (idleTimer !== null) clearTimeout(idleTimer);
	if (pauseTimer !== null) clearTimeout(pauseTimer);
	idleTimer = null;
	pauseTimer = null;
}

function lock() {
	clearTimers();
	pausedAt = null;
	if (_seed) _seed.fill(0);
	_seed   = null;
	_pubkey = null;
}

// Time since `then`, or forever if the clock is behind it.
function since(then: number): number {
	const ms = Date.now() - then;
	return ms < 0 ? Infinity : ms;
}

function armIdle() {
	if (idleTimer !== null) clearTimeout(idleTimer);
	idleTimer = setTimeout(checkIdle, Math.max(0, IDLE_LOCK_MS - since(lastActivity)));
}

function checkIdle() {
	idleTimer = null;
	if (_seed === null) return;
	if (since(lastActivity) >= IDLE_LOCK_MS) lock();
	else armIdle();
}

export const session = {
	get seed()   { return _seed; },
	get pubkey() { return _pubkey; },
	get locked() { return _seed === null; },

	/** Takes the key. The array is this session's from now on, and is wiped on lock. */
	unlock(seed: Uint8Array, pubkey: string) {
		if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('Private key must be 32 bytes');
		if (_seed !== seed) lock();
		_seed   = seed;
		_pubkey = pubkey;
		pausedAt = null;
		lastActivity = Date.now();
		armIdle();
	},

	/** Wipes the key and forgets it. */
	lock,

	/** The person touched the screen or pressed a key. */
	activity() {
		if (_seed === null) return;
		if (since(lastActivity) >= IDLE_LOCK_MS) { lock(); return; }
		lastActivity = Date.now();
	},

	/** The app went to the background. */
	paused() {
		if (_seed === null || pausedAt !== null) return;
		pausedAt = Date.now();
		pauseTimer = setTimeout(lock, PAUSE_GRACE_MS);
	},

	/** The app came back. */
	resumed() {
		if (_seed === null) return;
		if (pausedAt !== null) {
			const away = since(pausedAt);
			pausedAt = null;
			if (pauseTimer !== null) clearTimeout(pauseTimer);
			pauseTimer = null;
			if (away >= PAUSE_GRACE_MS) { lock(); return; }
		}
		if (since(lastActivity) >= IDLE_LOCK_MS) lock();
	},
};
