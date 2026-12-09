// Runs in the ISOLATED world. Bridges window.keystone (inject.ts, MAIN world) ↔ service worker.
// Never touches private key material — just passes messages.
//
// The channel: the window message bus is shared with every script on the page, so it carries
// one message only, inject.ts's hello with a private MessagePort. This script is listed first
// in the manifest so it is listening before that hello is posted. It takes the first hello,
// stops it reaching any other listener, and from then on reads requests from that port only.
// Each request brings its own reply port, and the answer goes back on that port alone.
//
// A sign request is answered in two steps, because the person may take longer to decide than
// Chrome keeps an idle worker alive. The worker answers at once with a request id, or a
// refusal. The result comes later as a message the worker pushes to this document; until
// then the request's reply port stays open here. The page stops waiting after 120 s, and so
// does this script.
//
// The public key is answered at once if the person has connected this site, and in the same
// two steps if not: the worker asks the person first. GET_STATUS says whether the site is
// connected; inject.ts shows a site that Keystone is installed only when it is.

(function () {
  // What a page may ask for, and the worker message each becomes. Nothing else is passed on.
  const REQUESTS: Record<string, (m: Record<string, unknown>) => Record<string, unknown>> = {
    GET_PUBKEY: () => ({ type: 'GET_PUBKEY' }),
    GET_STATUS: () => ({ type: 'GET_STATUS' }),
    SIGN_IN: m => ({ type: 'SIGN_IN_REQUEST', challenge: m['challenge'] }),
    APPROVE: m => ({ type: 'APPROVE_REQUEST', request: m['request'] }),
  };
  // The requests that end in a signature: answered by a later push, not by the worker's reply.
  const SIGNING = new Set(['SIGN_IN', 'APPROVE']);
  const WAIT_MS = 120_000;

  // Requests waiting for the person: the worker's request id → where the result goes, and
  // whether it is a signature or the public key that was asked for.
  const waiting = new Map<
    string,
    { reply: MessagePort; timer: ReturnType<typeof setTimeout>; signing: boolean }
  >();

  // A result for the page is a signed message or an error, and nothing else.
  function resultFor(value: unknown): Record<string, unknown> {
    const v = value as Record<string, unknown> | null;
    if (v && typeof v === 'object') {
      if (typeof v['error'] === 'string' && v['error']) return { error: v['error'] };
      if (v['signed'] && typeof v['signed'] === 'object') return { signed: v['signed'] };
    }
    return { error: 'Signing failed' };
  }

  // The answer to a request for the public key is the key, as a string, or an error.
  function keyFor(value: unknown): Record<string, unknown> {
    const v = value as Record<string, unknown> | null;
    if (v && typeof v === 'object') {
      if (typeof v['error'] === 'string' && v['error']) return { error: v['error'] };
      if (typeof v['pubkey'] === 'string' && v['pubkey']) return { pubkey: v['pubkey'] };
    }
    return { error: 'Keystone could not give the public key' };
  }

  // Answers a waiting request, once, with the kind of result it asked for.
  function settle(requestId: string, result: unknown) {
    const w = waiting.get(requestId);
    if (!w) return;
    waiting.delete(requestId);
    clearTimeout(w.timer);
    w.reply.postMessage(w.signing ? resultFor(result) : keyFor(result));
    w.reply.close();
  }

  // The worker's push. Only this extension can message this script; the check says so anyway.
  chrome.runtime.onMessage.addListener((msg: unknown, sender: chrome.runtime.MessageSender) => {
    if (sender.id !== chrome.runtime.id) return;
    const m = msg as Record<string, unknown> | null;
    if (!m || typeof m !== 'object' || m['type'] !== 'KEYSTONE_RESULT') return;
    if (typeof m['requestId'] !== 'string') return;
    settle(m['requestId'], m['result']);
  });

  async function onRequest(event: MessageEvent) {
    const reply = event.ports?.[0];
    if (!reply) return;
    const msg = event.data as Record<string, unknown> | null;
    const type = msg && typeof msg === 'object' ? msg['type'] : undefined;
    let keepOpen = false;
    try {
      if (typeof type !== 'string' || !Object.hasOwn(REQUESTS, type)) {
        reply.postMessage({ error: 'Unknown request' });
        return;
      }
      const r = (await chrome.runtime.sendMessage(REQUESTS[type](msg as Record<string, unknown>))) as
        | Record<string, unknown>
        | undefined;
      if (type === 'GET_STATUS') {
        reply.postMessage({ connected: !!r && typeof r === 'object' && r['connected'] === true });
        return;
      }
      const signing = SIGNING.has(type);
      const requestId = r && typeof r === 'object' ? r['requestId'] : undefined;
      if (typeof requestId !== 'string' || waiting.has(requestId)) {
        if (!signing) {
          // The key itself (this site is connected), or a refusal.
          reply.postMessage(keyFor(r));
          return;
        }
        // A refusal, or something that is not an answer at all. Never a result: results
        // only come by push.
        const refused = resultFor(r);
        reply.postMessage('error' in refused ? refused : { error: 'Signing failed' });
        return;
      }
      keepOpen = true;
      const timer = setTimeout(() => settle(requestId, { error: 'Keystone: request timed out' }), WAIT_MS);
      waiting.set(requestId, { reply, timer, signing });
    } catch (e) {
      reply.postMessage({ error: (e as Error).message });
    } finally {
      if (!keepOpen) reply.close();
    }
  }

  const CAPTURE = { capture: true };
  let taken = false;

  function onHello(event: MessageEvent) {
    if (taken) return;
    if (event.source !== window || event.origin !== window.location.origin) return;
    const data = event.data as Record<string, unknown> | null;
    if (!data || data['__ks_hello'] !== true) return;
    const port = event.ports?.[0];
    if (!port) return;
    taken = true;
    event.stopImmediatePropagation();
    window.removeEventListener('message', onHello, CAPTURE);
    port.onmessage = onRequest;
    port.postMessage({ __ks_ready: true });
  }

  window.addEventListener('message', onHello, CAPTURE);
})();
