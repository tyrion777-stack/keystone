// How often a site may ask the person for something.
//
// A site that can open approval windows at will can keep asking until the person clicks
// Approve to make it stop. So requests are refused, never queued:
//   - one open approval window per site: a second request is refused while the first waits,
//     and the waiting window is left as it is (raising it again would be the site's doing);
//   - three approval windows in all;
//   - a budget per site: three requests, one more every 20 s, and none left once the person
//     says no.
// The budgets are kept in chrome.storage.session, so stopping the worker does not reset them.
// Which windows are open is not kept here: the caller passes the sites of the requests that
// are waiting (pending-store.ts), so there is one record of that, not two.

export const LIMITS = Object.freeze({
  /** Requests a site may make at once before it has to wait. */
  capacity: 3,
  /** One more request per this many milliseconds. */
  refillMs: 20_000,
  /** Approval windows open at once, over all sites. */
  maxWindows: 3,
});

/** What a site has left: `tokens` as of the time `at` (milliseconds). */
export interface Bucket {
  tokens: number;
  at: number;
}

export type Buckets = Record<string, Bucket>;

export type Verdict = { ok: true; buckets: Buckets } | { ok: false; reason: string };

const ALREADY_WAITING = 'Keystone: a request from this site is already waiting for you';
const TOO_MANY_WINDOWS = 'Keystone: too many requests are waiting for you; answer or close one first';
const TOO_MANY_REQUESTS = 'Keystone: too many requests from this site; try again in a moment';

// What the site has at `now`. A bucket that is not two finite numbers counts as empty, and a
// clock that went backwards adds nothing.
function tokensAt(bucket: unknown, now: number): number {
  if (bucket === undefined) return LIMITS.capacity;
  const b = bucket as Partial<Bucket> | null;
  if (!b || typeof b !== 'object' || !Number.isFinite(b.tokens) || !Number.isFinite(b.at)) return 0;
  const had = Math.min(LIMITS.capacity, Math.max(0, b.tokens as number));
  const gained = Math.max(0, now - (b.at as number)) / LIMITS.refillMs;
  return Math.min(LIMITS.capacity, had + gained);
}

// Sites whose budget is full again need no entry, so the state does not grow with every site
// ever visited.
function settled(buckets: Buckets, now: number): Buckets {
  const out: Buckets = {};
  for (const origin of Object.keys(buckets)) {
    const tokens = tokensAt(buckets[origin], now);
    if (tokens < LIMITS.capacity) out[origin] = { tokens, at: now };
  }
  return out;
}

/**
 * May `origin` open an approval window now? `open` is the site of every request waiting for
 * the person. A refusal changes nothing; an admission costs the site one request.
 */
export function admit(buckets: Buckets, open: readonly string[], origin: string, now: number): Verdict {
  if (open.includes(origin)) return { ok: false, reason: ALREADY_WAITING };
  if (open.length >= LIMITS.maxWindows) return { ok: false, reason: TOO_MANY_WINDOWS };
  const tokens = tokensAt(Object.hasOwn(buckets, origin) ? buckets[origin] : undefined, now);
  if (tokens < 1) return { ok: false, reason: TOO_MANY_REQUESTS };
  const next = settled(buckets, now);
  next[origin] = { tokens: tokens - 1, at: now };
  return { ok: true, buckets: next };
}

/** The person said no to `origin`: it has nothing left, and waits 20 s for its next request. */
export function emptyBucket(buckets: Buckets, origin: string, now: number): Buckets {
  const next = settled(buckets, now);
  next[origin] = { tokens: 0, at: now };
  return next;
}

const KEY = 'rate_limit';

async function load(): Promise<Buckets> {
  const d = await chrome.storage.session.get(KEY);
  const stored = d[KEY] as unknown;
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return {};
  return stored as Buckets;
}

/**
 * Checks the limits for `origin` and, if it may ask, takes one request from its budget.
 * Returns null when admitted, otherwise the refusal to give the page. Throws if
 * chrome.storage.session cannot be used: the caller refuses the request.
 */
export async function admitRequest(origin: string, open: readonly string[], now: number): Promise<string | null> {
  const verdict = admit(await load(), open, origin, now);
  if (!verdict.ok) return verdict.reason;
  await chrome.storage.session.set({ [KEY]: verdict.buckets });
  return null;
}

/** Records that the person said no to `origin` (Deny, Escape, or closing the window). */
export async function requestDenied(origin: string, now: number): Promise<void> {
  await chrome.storage.session.set({ [KEY]: emptyBucket(await load(), origin, now) });
}
