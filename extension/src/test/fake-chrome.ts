// A stand-in for the parts of the chrome.* API the extension's pages and worker use, for tests.
// Storage areas are plain Maps; messages go to whatever listener the code under test registers.
import { vi } from 'vitest';

type Listener = (
  msg: Record<string, unknown>,
  sender: { id: string; url: string },
  sendResponse: (r: unknown) => void,
) => boolean | undefined;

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
  const chrome = {
    runtime: {
      id: EXT_ID,
      getURL: (p = '') => `chrome-extension://${EXT_ID}/${p}`,
      onMessage: { addListener: (f: Listener) => { listener = f; } },
      sendMessage: vi.fn(async (_msg: Record<string, unknown>): Promise<unknown> => undefined),
    },
    storage: { local: area(local), session: area(session) },
    windows: { create: vi.fn(async () => ({})) },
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

  return { chrome, local, session, sendFromPopup };
}
