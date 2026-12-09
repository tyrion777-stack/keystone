// The requests waiting for the person, kept in chrome.storage.session.
//
// Chrome stops an idle worker after about 30 s, and an approval window can stay open longer
// than that. So nothing about a waiting request lives in the worker's memory: each is a
// record `req_<id>` here, holding what to show, which document asked (so the answer can be
// pushed to that document and no other), which window is showing it, and when it runs out.
// storage.session is memory only: it survives a stopped worker, not a closed browser.
//
// Everything here fails closed. A record that is missing, malformed or past its time is no
// request at all, and so is a store that cannot be read. Only what is waiting is ever
// written: a signed result is never stored.

import { Refused, type Pending } from './requests';

/** How long the person has to answer. The page stops waiting after the same time. */
export const REQUEST_TTL_MS = 120_000;

/** The document that asked, as Chrome reported it; the answer goes there and nowhere else. */
export interface Asker {
  tabId: number;
  frameId: number;
  documentId: string;
}

export interface RequestRecord extends Asker {
  pending: Pending;
  origin: string;
  /** The approval window; null for the instant before it exists. */
  windowId: number | null;
  /** Milliseconds; from then on the request is gone. */
  expiresAt: number;
}

export class StoreUnavailable extends Refused {
  constructor() {
    super('Keystone cannot keep track of requests right now; nothing was signed');
  }
}

const PREFIX = 'req_';
const KINDS = ['sign-in', 'approve', 'blocked', 'connect'];

function isRecord(value: unknown): value is RequestRecord {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  const p = v['pending'] as Record<string, unknown> | null;
  return (
    typeof v['origin'] === 'string' &&
    Number.isInteger(v['tabId']) &&
    Number.isInteger(v['frameId']) &&
    typeof v['documentId'] === 'string' &&
    v['documentId'] !== '' &&
    (v['windowId'] === null || Number.isInteger(v['windowId'])) &&
    Number.isFinite(v['expiresAt']) &&
    !!p &&
    typeof p === 'object' &&
    KINDS.includes(p['kind'] as string) &&
    p['origin'] === v['origin']
  );
}

// Live: well-formed, not yet expired, and not claiming more time than any request is given
// (which would mean the clock moved or the record is not ours).
function live(value: unknown, now: number): RequestRecord | null {
  if (!isRecord(value)) return null;
  if (now >= value.expiresAt || value.expiresAt > now + REQUEST_TTL_MS) return null;
  return value;
}

/** Stores a new request. Throws StoreUnavailable if it cannot be stored. */
export async function putRequest(id: string, record: RequestRecord): Promise<void> {
  try {
    await chrome.storage.session.set({ [PREFIX + id]: record });
  } catch {
    throw new StoreUnavailable();
  }
}

/** The waiting request, or null: missing, malformed, expired, or the store cannot be read. */
export async function getRequest(id: string, now: number): Promise<RequestRecord | null> {
  try {
    const d = await chrome.storage.session.get(PREFIX + id);
    return live(d[PREFIX + id], now);
  } catch {
    return null;
  }
}

/**
 * Takes the request out of the store, for whoever decides it. Null if there is nothing live
 * to take, or if it could not be removed: a request left in the store could be decided twice.
 * Callers run this one at a time (see `oneAtATime` in background.ts).
 */
export async function takeRequest(id: string, now: number): Promise<RequestRecord | null> {
  try {
    const d = await chrome.storage.session.get(PREFIX + id);
    const record = live(d[PREFIX + id], now);
    if (!record) return null;
    await chrome.storage.session.remove(PREFIX + id);
    return record;
  } catch {
    return null;
  }
}

/** Notes which window shows the request. False if the request is no longer waiting. */
export async function setRequestWindow(id: string, windowId: number, now: number): Promise<boolean> {
  try {
    const record = await getRequest(id, now);
    if (!record) return false;
    await chrome.storage.session.set({ [PREFIX + id]: { ...record, windowId } });
    return true;
  } catch {
    return false;
  }
}

async function everything(): Promise<[string, unknown][]> {
  const all = await chrome.storage.session.get(null);
  return Object.entries(all)
    .filter(([key]) => key.startsWith(PREFIX))
    .map(([key, value]) => [key.slice(PREFIX.length), value]);
}

/** Every live request, with its id. Throws StoreUnavailable if the store cannot be read. */
export async function openRequests(now: number): Promise<[string, RequestRecord][]> {
  let all: [string, unknown][];
  try {
    all = await everything();
  } catch {
    throw new StoreUnavailable();
  }
  const out: [string, RequestRecord][] = [];
  for (const [id, value] of all) {
    const record = live(value, now);
    if (record) out.push([id, record]);
  }
  return out;
}

/** The live request shown in this window, with its id, or null. */
export async function requestForWindow(windowId: number, now: number): Promise<[string, RequestRecord] | null> {
  try {
    return (await openRequests(now)).find(([, r]) => r.windowId === windowId) ?? null;
  } catch {
    return null;
  }
}

/**
 * Removes every request that is not live. Returns the well-formed ones among them, so the
 * caller can close their windows and tell their pages.
 */
export async function sweepExpired(now: number): Promise<[string, RequestRecord][]> {
  try {
    const dead = (await everything()).filter(([, value]) => !live(value, now));
    if (dead.length === 0) return [];
    await chrome.storage.session.remove(dead.map(([id]) => PREFIX + id));
    return dead.filter((e): e is [string, RequestRecord] => isRecord(e[1]));
  } catch {
    return [];
  }
}
