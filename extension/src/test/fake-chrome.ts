// A stand-in for the parts of the chrome.* API the extension's pages and worker use, for tests.
// Storage areas are plain Maps; messages go to whatever listener the code under test registers.
import { vi } from 'vitest';

interface Sender {
  id: string;
  url: string;
  origin?: string;
  tab?: { id: number };
  frameId?: number;
  documentId?: string;
}

type Listener = (
  msg: Record<string, unknown>,
  sender: Sender,
  sendResponse: (r: unknown) => void,
) => boolean | undefined;

/** Where a web page's message comes from, as Chrome reports it to the worker. */
export interface PageSender {
  origin: string;
  tabId?: number;
  frameId?: number;
  documentId?: string;
}

const EXT_ID = 'test-extension-id';

function area(m: Map<string, unknown>) {
  return {
    get: async (keys?: string | string[] | null) => {
      const ks = keys == null ? [...m.keys()] : Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const k of ks) if (m.has(k)) out[k] = m.get(k);
      return out;
    },
    set: async (items: Record<string, unknown>) => {
      for (const [k, v] of Object.entries(items)) m.set(k, v);
    },
    remove: async (keys: string | string[]) => {
      for (const k of Array.isArray(keys) ? keys : [keys]) m.delete(k);
    },
  };
}

export function installFakeChrome() {
  const local = new Map<string, unknown>();
  const session = new Map<string, unknown>();
  let listener: Listener | null = null;
  const windowListeners: ((windowId: number) => void)[] = [];
  let nextWindowId = 100;
  // What the person is looking at: the active tab of the last focused browser window.
  const active = { url: 'https://desk.example.com/account' };
  // Origins the extension may reach (host permissions), as match patterns.
  const granted = new Set<string>();
  const chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (p = '') => `chrome-extension://${EXT_ID}/${p}`,
      onMessage: { addListener: (f: Listener) => { listener = f; } },
      sendMessage: vi.fn(async (_msg: Record<string, unknown>): Promise<unknown> => undefined),
    },
    storage: { local: area(local), session: area(session) },
    windows: {
      create: vi.fn(async (_options?: unknown): Promise<{ id?: number }> => ({ id: nextWindowId++ })),
      remove: vi.fn(async (_windowId: number): Promise<void> => undefined),
      update: vi.fn(async (_windowId: number, _info: unknown): Promise<void> => undefined),
      onRemoved: { addListener: (f: (windowId: number) => void) => { windowListeners.push(f); } },
      getLastFocused: vi.fn(async (_query?: unknown) => ({ tabs: [{ active: true, url: active.url }] })),
    },
    permissions: {
      contains: vi.fn(async (p: { origins?: string[] }) => (p.origins ?? []).every(o => granted.has(o))),
      request: vi.fn(async (p: { origins?: string[] }) => {
        for (const o of p.origins ?? []) granted.add(o);
        return true;
      }),
    },
    tabs: {
      sendMessage: vi.fn(
        async (_tabId: number, _msg: unknown, _options?: unknown): Promise<unknown> => undefined,
      ),
    },
  };
  (globalThis as unknown as { chrome: unknown }).chrome = chrome;

  // Delivers a message to the worker's listener as if one of the extension's own pages sent it.
  function sendFromPopup(msg: Record<string, unknown>): Promise<Record<string, unknown>> {
    return new Promise(resolve => {
      if (!listener) throw new Error('no onMessage listener registered');
      const async = listener(msg, { id: EXT_ID, url: chrome.runtime.getURL('popup.html') }, r =>
        resolve(r as Record<string, unknown>),
      );
      if (!async) resolve(undefined as unknown as Record<string, unknown>);
    });
  }

  function deliver(msg: Record<string, unknown>, sender: Sender): Promise<Record<string, unknown>> {
    return new Promise(resolve => {
      if (!listener) throw new Error('no onMessage listener registered');
      const async = listener(msg, sender, r => resolve(r as Record<string, unknown>));
      if (!async) resolve(undefined as unknown as Record<string, unknown>);
    });
  }

  // Delivers a message to the worker's listener as content.ts would, from a web page.
  function sendFromPage(msg: Record<string, unknown>, from: PageSender): Promise<Record<string, unknown>> {
    return deliver(msg, {
      id: EXT_ID,
      url: `${from.origin}/`,
      origin: from.origin,
      tab: from.tabId === undefined ? undefined : { id: from.tabId },
      frameId: from.frameId,
      documentId: from.documentId,
    });
  }

  // The person (or the browser) closed a window. A restarted worker registers again, and only
  // its latest listener is alive, as only the latest worker is.
  function closeWindow(windowId: number) {
    windowListeners.at(-1)?.(windowId);
  }

  // Delivers a message to the registered listener as the worker's chrome.tabs.sendMessage would
  // (for content.ts, which listens for pushed results).
  function sendFromWorker(msg: Record<string, unknown>, senderId: string = EXT_ID): void {
    if (!listener) throw new Error('no onMessage listener registered');
    listener(msg, { id: senderId, url: `chrome-extension://${senderId}/service-worker-loader.js` }, () => {});
  }

  return { chrome, local, session, active, granted, sendFromPopup, sendFromPage, sendFromWorker, closeWindow };
}
