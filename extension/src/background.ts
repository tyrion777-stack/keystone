import {
  KEY_FORMAT,
  KeyFormatError,
  encryptSeed,
  openStoredSeed,
  signMessage,
  getPublicKeyHex,
  generateSeed,
  seedFromHex,
} from './crypto';
import {
  contentToSign,
  pinAfterApproval,
  prepareApproval,
  prepareSignIn,
  Refused,
  type Pending,
  type Pins,
  type ToSign,
} from './requests';
import {
  REQUEST_TTL_MS,
  getRequest,
  openRequests,
  putRequest,
  requestForWindow,
  setRequestWindow,
  sweepExpired,
  takeRequest,
  StoreUnavailable,
  type Asker,
  type RequestRecord,
} from './pending-store';
import { admitRequest, requestDenied } from './rate-limit';
import { connectSite, isConnected, listConnections, loadConnections, revokeConnection } from './connections';
import { newPasswordProblem } from './password-strength';
import { createPairing } from './pair-flow';
import { nowSeconds, type SignedMessage } from '../../wasm/js/keystone-core';

// The life of a page's request. Chrome stops this worker when it has been idle for about
// 30 s, and the approval window can stay open longer, so nothing about a waiting request is
// kept in memory here:
//   1. The page asks. After the checks and the limits (rate-limit.ts), the request is stored
//      in chrome.storage.session (pending-store.ts), the approval window opens, and the page
//      is answered at once with {requestId}. That answer carries no result.
//   2. The person decides in the window. Whichever worker is running then takes the request
//      out of the store (so it is decided once), signs if that is the decision, and pushes
//      the result to the document that asked, by tab, frame and document id. A page that
//      navigated away is another document and gets nothing.
// Closing the window is Deny. A request that is missing or older than 120 s is no request:
// nothing is signed for it. If storage.session cannot be used, requests are refused. A signed
// result is pushed or dropped, never stored.
//
// The public key is asked for the same way. A page gets it at once only if the person has
// connected its site (connections.ts). Otherwise the request waits in the same store, under
// the same limits, behind the same window, and the key is pushed when the person approves.

// What is pushed to the page: a signature, or the public key for a connect request, or an error.
interface SignResult {
  signed?: SignedMessage;
  pubkey?: string;
  error?: string;
}

const DENIED = 'User denied the request';
const TIMED_OUT = 'Keystone: request timed out';
const NO_KEY = 'No key configured';

// Steps that read the store and then change it run one at a time, so two requests arriving
// together cannot both pass the limits, and two decisions cannot both take one request.
let queue: Promise<unknown> = Promise.resolve();
function oneAtATime<T>(step: () => Promise<T>): Promise<T> {
  const result = queue.then(step);
  queue = result.catch(() => undefined);
  return result;
}

// A web page reaches the worker only through content.ts, and only with these messages.
// Everything else (setup, unlock, approving a request, listing and disconnecting sites) comes
// from the extension's own pages.
const PAGE_MESSAGES = new Set(['GET_PUBKEY', 'GET_STATUS', 'SIGN_IN_REQUEST', 'APPROVE_REQUEST']);

function isExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  return sender.id === chrome.runtime.id && (sender.url ?? '').startsWith(chrome.runtime.getURL(''));
}

// The origin of the page that sent the message, as the browser reports it. Never a field of the
// message itself, which the page could set.
function senderOrigin(sender: chrome.runtime.MessageSender): string | null {
  try {
    const origin = sender.origin ?? new URL(sender.url ?? '').origin;
    return /^https?:\/\//.test(origin) ? origin : null;
  } catch {
    return null;
  }
}

// The document that sent the message, as the browser reports it: where the answer will go.
function asker(sender: chrome.runtime.MessageSender): Asker | null {
  const tabId = sender.tab?.id;
  const { frameId, documentId } = sender;
  if (!Number.isInteger(tabId) || (tabId as number) < 0) return null;
  if (!Number.isInteger(frameId) || (frameId as number) < 0) return null;
  if (typeof documentId !== 'string' || documentId === '') return null;
  return { tabId: tabId as number, frameId: frameId as number, documentId };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!isExtensionPage(sender) && !PAGE_MESSAGES.has(msg?.type)) return false;

  switch (msg.type) {
    case 'CHECK_SETUP':
      chrome.storage.local.get('encryptedSeed').then(d => {
        sendResponse({ hasKey: !!d['encryptedSeed'] });
      });
      return true;

    case 'SETUP_IMPORT':
      setupFromHex(msg.privkeyHex as string, msg.password as string).then(sendResponse);
      return true;

    case 'SETUP_GENERATE':
      setupGenerate(msg.password as string).then(sendResponse);
      return true;

    case 'GET_PUBKEY': {
      // The popup reads the key directly. A web page gets it only once its site is connected.
      if (isExtensionPage(sender)) {
        storedPubkey().then(pubkey => sendResponse({ pubkey }));
        return true;
      }
      const origin = senderOrigin(sender);
      const from = asker(sender);
      if (!origin || !from) {
        sendResponse({ error: 'Keystone cannot tell which page is asking' });
        return false;
      }
      pubkeyFor(origin, from).catch(refusal).then(sendResponse);
      return true;
    }

    case 'GET_STATUS': {
      // Whether the asking page's site is connected, and nothing more. An extension page is
      // no site.
      const origin = isExtensionPage(sender) ? null : senderOrigin(sender);
      if (!origin) {
        sendResponse({ connected: false });
        return false;
      }
      isConnected(origin).then(
        connected => sendResponse({ connected }),
        () => sendResponse({ connected: false }),
      );
      return true;
    }

    // Extension pages only: the check at the top of this listener ignores these from a page.
    case 'LIST_CONNECTIONS':
      loadConnections().then(
        all => sendResponse({ connections: listConnections(all) }),
        () => sendResponse({ connections: [] }),
      );
      return true;

    case 'REVOKE_CONNECTION':
      oneAtATime(() => revokeConnection(msg.origin)).then(
        ok => sendResponse({ ok }),
        () => sendResponse({ ok: false }),
      );
      return true;

    case 'GET_SESSION_STATUS':
      getSession().then(s => sendResponse({ locked: !s }));
      return true;

    case 'UNLOCK':
      unlockWithPassword(msg.password as string).then(sendResponse);
      return true;

    case 'LOCK':
      chrome.storage.session.remove('session').then(() => sendResponse({ ok: true }));
      return true;

    case 'SIGN_IN_REQUEST':
    case 'APPROVE_REQUEST': {
      const origin = senderOrigin(sender);
      const from = asker(sender);
      if (isExtensionPage(sender) || !origin || !from) {
        sendResponse({ error: 'Sign requests come from web pages only' });
        return false;
      }
      const prepare =
        msg.type === 'SIGN_IN_REQUEST'
          ? prepareSignIn(msg.challenge, origin)
          : loadPins().then(pins => prepareApproval(msg.request, origin, pins));
      prepare.then(p => askPerson(p, from)).catch(refusal).then(sendResponse);
      return true;
    }

    case 'FORGET_PIN':
      forgetPin(msg.requestId as string).then(sendResponse);
      return true;

    case 'SIGN_APPROVED':
      handleApproved(msg.requestId as string, msg.password as string | undefined).then(sendResponse);
      return true;

    case 'SIGN_DENIED':
      deny(msg.requestId as string).then(
        () => sendResponse({ ok: true }),
        () => sendResponse({ ok: false }),
      );
      return true;

    case 'GET_PENDING':
      getPending(msg.requestId as string).then(sendResponse, () => sendResponse(null));
      return true;

    default: {
      // Adding a device (pair-flow.ts): PAIR_* messages, from the extension's own pages only
      // (the check at the top of this listener).
      const answer = pairing.handle(msg as Record<string, unknown>);
      if (!answer) return false;
      answer.then(sendResponse, () => sendResponse({ error: 'Keystone could not do that' }));
      return true;
    }
  }
});

// Closing the approval window is the person saying no.
chrome.windows.onRemoved.addListener(windowId => {
  windowClosed(windowId).catch(() => undefined);
});

async function windowClosed(windowId: number): Promise<void> {
  const taken = await oneAtATime(async () => {
    const found = await requestForWindow(windowId, Date.now());
    if (!found) return null;
    const record = await takeRequest(found[0], Date.now());
    return record ? { requestId: found[0], record } : null;
  });
  if (taken) await refused(taken.requestId, taken.record);
}

// A worker that starts may find requests that ran out while no worker was running.
void sweep();

// Adding a device. The pairing's secrets stay in this worker and chrome.storage.session.
const pairing = createPairing({ seed: () => getSession() });
void pairing.resume();

// What the approval window shows: the request itself, not where it came from. Missing or
// expired: null, and the window says so.
async function getPending(requestId: string): Promise<(Pending & { unlocked: boolean }) | null> {
  const record = await getRequest(requestId, Date.now());
  if (!record) return null;
  return { ...record.pending, unlocked: !!(await getSession()) };
}

// Pushes the result to the document that asked. If that document is gone (closed, or
// navigated away) the result is dropped.
async function push(requestId: string, to: Asker, result: SignResult): Promise<void> {
  try {
    await chrome.tabs.sendMessage(
      to.tabId,
      { type: 'KEYSTONE_RESULT', requestId, result },
      { frameId: to.frameId, documentId: to.documentId },
    );
  } catch {
    // Nobody is listening any more.
  }
}

// The person said no: the page is told, and the site has no requests left for a while.
async function refused(requestId: string, record: RequestRecord): Promise<void> {
  try {
    await requestDenied(record.origin, Date.now());
  } catch {
    console.error('Keystone: could not record the refusal');
  }
  await push(requestId, record, { error: DENIED });
}

async function deny(requestId: string): Promise<void> {
  const record = await oneAtATime(() => takeRequest(requestId, Date.now()));
  if (record) await refused(requestId, record);
}

// Removes requests that ran out, closes their windows and tells their pages.
async function sweep(): Promise<void> {
  const expired = await oneAtATime(() => sweepExpired(Date.now()));
  for (const [requestId, record] of expired) {
    if (record.windowId !== null) chrome.windows.remove(record.windowId).catch(() => undefined);
    void push(requestId, record, { error: TIMED_OUT });
  }
}

async function setupFromHex(privkeyHex: string, password: string) {
  try {
    const seed = seedFromHex(privkeyHex);
    return await storeSeed(seed, password);
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

async function setupGenerate(password: string) {
  const seed = generateSeed();
  const privkeyHex = bytesToHex(seed);
  const result = await storeSeed(seed, password);
  // The new key goes back to the popup for backup only if it was actually stored.
  return result.ok ? { ...result, privkeyHex } : result;
}

// Every new key passes through here, so this is where the password rule is enforced: the popup
// checks it too, but anything can send a SETUP message from an extension page. Unlocking does not
// check it, so a key stored under an older, shorter password still opens.
async function storeSeed(seed: Uint8Array, password: string) {
  const problem = newPasswordProblem(password);
  if (problem) return { ok: false, error: problem };
  try {
    const encryptedSeed = await encryptSeed(seed, password);
    const pubkeyHex = getPublicKeyHex(seed);
    await chrome.storage.local.set({ encryptedSeed, keyFormat: KEY_FORMAT, pubkeyHex });
    await saveSession(seed);
    return { ok: true, pubkeyHex };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

async function unlockWithPassword(password: string) {
  try {
    const storage = await chrome.storage.local.get(['encryptedSeed', 'keyFormat', 'pubkeyHex']);
    if (!storage['encryptedSeed']) return { ok: false, error: 'No key configured' };
    const seed = await openWithPassword(storage, password);
    await saveSession(seed);
    return { ok: true, pubkeyHex: storage['pubkeyHex'] as string };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

// Opens the stored key and, when it was in an older format, replaces it with the v3 blob.
// The blob and `keyFormat` go in one write, so storage never holds one without the other.
// If the write fails the old blob is still there and still opens; the next unlock tries again.
async function openWithPassword(storage: Record<string, unknown>, password: string): Promise<Uint8Array> {
  const { seed, migrated } = await openStoredSeed(
    { encryptedSeed: storage['encryptedSeed'] as string, keyFormat: storage['keyFormat'] },
    password,
  );
  if (migrated) {
    try {
      await chrome.storage.local.set(migrated);
    } catch {
      console.error('Keystone: could not save the key in the new format');
    }
  }
  return seed;
}

async function storedPubkey(): Promise<string | null> {
  const d = await chrome.storage.local.get('pubkeyHex');
  const pubkey = d['pubkeyHex'];
  return typeof pubkey === 'string' && pubkey ? pubkey : null;
}

// The public key for a page. A connected site gets it at once. Any other site gets a connect
// window, like every other request: the key follows by push if the person approves.
async function pubkeyFor(origin: string, from: Asker): Promise<SignResult | { requestId: string }> {
  if (await isConnected(origin)) {
    const pubkey = await storedPubkey();
    return pubkey ? { pubkey } : { error: NO_KEY };
  }
  return askPerson({ kind: 'connect', origin }, from);
}

// The person approved, so the site may know the key from now on. A signature given to a site
// carries the key, so approving one connects the site as well.
async function connect(origin: string): Promise<void> {
  await oneAtATime(() => connectSite(origin, nowSeconds()));
}

// Every request opens the approval window, locked or not: the person sees which site is asking
// before anything is signed. Unlocked only means no password is asked for.
function refusal(e: unknown): SignResult {
  if (e instanceof Refused) return { error: e.message };
  console.error('Keystone: request failed', e);
  return { error: 'Keystone could not check that request' };
}

// Every request that passed its checks and the limits opens the approval window, locked or
// not: the person sees which site is asking, and for what, before anything is signed. The page
// gets the request's id now; the result is pushed to it when the person has decided.
async function askPerson(p: Pending, from: Asker): Promise<{ requestId: string } | { error: string }> {
  await sweep();
  const requestId = crypto.randomUUID();

  const refusedBecause = await oneAtATime(async () => {
    const now = Date.now();
    const open = await openRequests(now);
    let reason: string | null;
    try {
      reason = await admitRequest(p.origin, open.map(([, r]) => r.origin), now);
    } catch {
      throw new StoreUnavailable();
    }
    if (reason) return reason;
    await putRequest(requestId, {
      pending: p,
      origin: p.origin,
      ...from,
      windowId: null,
      expiresAt: now + REQUEST_TTL_MS,
    });
    return null;
  });
  if (refusedBecause) return { error: refusedBecause };

  let windowId: number | undefined;
  try {
    const win = await chrome.windows.create({
      url: chrome.runtime.getURL(`approval.html?id=${requestId}`),
      type: 'popup',
      width: 420,
      height: p.kind === 'sign-in' || p.kind === 'connect' ? 360 : 480,
      focused: true,
    });
    windowId = win?.id;
  } catch {
    windowId = undefined;
  }
  if (windowId === undefined) {
    await oneAtATime(() => takeRequest(requestId, Date.now()));
    return { error: 'Keystone could not open its approval window' };
  }

  // The window is the only way to answer, so the request must know it: closing it is Deny.
  // If the request was decided in the meantime there is nothing left to note.
  await oneAtATime(() => setRequestWindow(requestId, windowId, Date.now()));
  // While this worker lives it closes the window on time. If it is stopped first, the next
  // worker to start does (sweep), and a request past its time is never signed either way.
  setTimeout(() => void sweep(), REQUEST_TTL_MS + 100);
  return { requestId };
}

// Service keys pinned per site, from the first request the person approved there.
async function loadPins(): Promise<Pins> {
  const d = await chrome.storage.local.get('pins');
  return (d['pins'] as Pins | undefined) ?? {};
}

// No password means the person approved while unlocked: sign with the session seed.
// Signs only for a request that is still waiting, and only once: the request is taken out of
// the store before anything is signed, so a second Approve, from this worker or the next,
// finds nothing. `{}` tells the window it can close; it does not mean anything was signed.
async function handleApproved(requestId: string, password: string | undefined): Promise<{ error?: string }> {
  // Ends the request with an error, if it is still waiting.
  const finish = async (result: SignResult) => {
    const record = await oneAtATime(() => takeRequest(requestId, Date.now()));
    if (record) await push(requestId, record, result);
  };

  try {
    const waiting = await getRequest(requestId, Date.now());
    if (!waiting) {
      // Missing, expired or already decided: nothing to sign. Clear away what ran out.
      await sweep();
      return {};
    }
    if (waiting.pending.kind === 'connect') {
      await connectApproved(requestId);
      return {};
    }

    const storage = await chrome.storage.local.get(['encryptedSeed', 'keyFormat']);
    if (!storage['encryptedSeed']) {
      await finish({ error: NO_KEY });
      return {};
    }

    let seed: Uint8Array;
    if (password) {
      try {
        seed = await openWithPassword(storage, password);
      } catch (e) {
        // A key this build refuses to open is not a wrong password: asking again cannot help.
        if (e instanceof KeyFormatError) {
          await finish({ error: e.message });
          return {};
        }
        return { error: 'WRONG_PASSWORD' };
      }
      await saveSession(seed);
    } else {
      const session = await getSession();
      if (!session) return { error: 'LOCKED' };
      seed = session;
    }

    // From here the request is this call's alone. Unlocking took time (Argon2id): the request
    // may have run out, been denied, or been approved by another click in the meantime.
    const record = await oneAtATime(() => takeRequest(requestId, Date.now()));
    if (!record) return {};
    const req = record.pending;
    let result: SignResult;
    try {
      const pins = await loadPins();
      const toSign: ToSign = await contentToSign(req, pins);
      const pinned = pinAfterApproval(req, pins, nowSeconds());
      if (pinned) await chrome.storage.local.set({ pins: pinned });
      result = { signed: signMessage(seed, toSign.kind, toSign.content) };
    } catch (e) {
      result = refusal(e);
    }
    if (result.signed) {
      // The signature tells the site the key. If this cannot be recorded the site is asked
      // about once more later; the signature the person approved still goes out.
      await connect(record.origin).catch(() => console.error('Keystone: could not record the connection'));
    }
    await push(requestId, record, result);
    return {};
  } catch (e) {
    await finish({ error: (e as Error).message });
    return {};
  }
}

// The person approved a connect request. No password and no unlocking: nothing is signed, and
// the public key is not a secret from the person. The request is taken out of the store first,
// so it is decided once. The key goes to the page only after the connection is recorded; if it
// cannot be recorded, the page gets an error and no key.
async function connectApproved(requestId: string): Promise<void> {
  const record = await oneAtATime(() => takeRequest(requestId, Date.now()));
  if (!record || record.pending.kind !== 'connect') return;
  let result: SignResult;
  try {
    const pubkey = await storedPubkey();
    if (pubkey) await connect(record.origin);
    result = pubkey ? { pubkey } : { error: NO_KEY };
  } catch {
    result = { error: 'Keystone could not connect this site' };
  }
  await push(requestId, record, result);
}

// The person chose to forget a site's old key after seeing it change. Nothing is signed; the
// site has to ask again, and is then treated as new.
async function forgetPin(requestId: string): Promise<{ ok: boolean }> {
  const record = await oneAtATime(async () => {
    const waiting = await getRequest(requestId, Date.now());
    if (!waiting || waiting.pending.kind !== 'blocked') return null;
    return takeRequest(requestId, Date.now());
  });
  if (!record) return { ok: false };
  const pins = await loadPins();
  delete pins[record.origin];
  await chrome.storage.local.set({ pins });
  await push(requestId, record, { error: 'The site’s old key was forgotten. Ask again.' });
  return { ok: true };
}

// Session: decrypted seed stored in chrome.storage.session (cleared on browser close).
// Expires after 30 minutes of inactivity.

async function getSession(): Promise<Uint8Array | null> {
  const d = await chrome.storage.session.get('session');
  const s = d['session'] as { seed: number[]; exp: number } | undefined;
  if (!s) return null;
  if (Date.now() > s.exp) {
    await chrome.storage.session.remove('session');
    return null;
  }
  // Extend on use
  await chrome.storage.session.set({ session: { seed: s.seed, exp: Date.now() + 1_800_000 } });
  return new Uint8Array(s.seed);
}

async function saveSession(seed: Uint8Array): Promise<void> {
  await chrome.storage.session.set({
    session: { seed: Array.from(seed), exp: Date.now() + 1_800_000 },
  });
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}
