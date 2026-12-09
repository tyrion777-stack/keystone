// The sites the person has connected, kept in chrome.storage.local.
//
// The person's public key is the same on every site, so a site that learns it can recognise
// the person wherever else that key shows up. A page therefore gets the key only when its
// site is listed here. A site gets listed when the person approves its connect request, or
// approves a sign-in or a request there (the signature carries the key anyway), and is taken
// off the list from the popup.
//
// Sites are named by origin, as Chrome reports it for the page. A record that is missing or
// malformed is no connection.

/**
 * One connected site. Only `since` is read today. When a person can hold more than one key,
 * the key shown to the site is named here too; fields this build does not know are kept.
 */
export interface Connection {
  /** When the person first connected the site, in seconds. */
  since: number;
}

export type Connections = Record<string, Connection>;

const KEY = 'connections';

function isConnection(value: unknown): value is Connection {
  return !!value && typeof value === 'object' && Number.isFinite((value as Connection).since);
}

/** Every connected site. Throws if chrome.storage.local cannot be read. */
export async function loadConnections(): Promise<Connections> {
  const stored = (await chrome.storage.local.get(KEY))[KEY] as unknown;
  const out: Connections = {};
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return out;
  for (const origin of Object.keys(stored)) {
    const value = (stored as Record<string, unknown>)[origin];
    if (isConnection(value)) out[origin] = value;
  }
  return out;
}

/** Has the person connected this site? */
export async function isConnected(origin: string): Promise<boolean> {
  return Object.hasOwn(await loadConnections(), origin);
}

/**
 * Lists the site as connected from `now` (seconds). A site already listed keeps its record.
 * Callers run this and `revokeConnection` one at a time (see `oneAtATime` in background.ts).
 */
export async function connectSite(origin: string, now: number): Promise<void> {
  const all = await loadConnections();
  if (Object.hasOwn(all, origin)) return;
  all[origin] = { since: now };
  await chrome.storage.local.set({ [KEY]: all });
}

/** Takes the site off the list. False if it was not on it. */
export async function revokeConnection(origin: unknown): Promise<boolean> {
  if (typeof origin !== 'string') return false;
  const all = await loadConnections();
  if (!Object.hasOwn(all, origin)) return false;
  delete all[origin];
  await chrome.storage.local.set({ [KEY]: all });
  return true;
}

/** The connected sites for the popup, oldest first. */
export function listConnections(all: Connections): { origin: string; since: number }[] {
  return Object.keys(all)
    .map(origin => ({ origin, since: all[origin].since }))
    .sort((a, b) => a.since - b.since || a.origin.localeCompare(b.origin));
}
