// Runs in the ISOLATED world. Bridges window.keystone (inject.ts, MAIN world) ↔ service worker.
// Never touches private key material — just passes messages.
//
// The channel: the window message bus is shared with every script on the page, so it carries
// one message only, inject.ts's hello with a private MessagePort. This script is listed first
// in the manifest so it is listening before that hello is posted. It takes the first hello,
// stops it reaching any other listener, and from then on reads requests from that port only.
// Each request brings its own reply port, and the answer goes back on that port alone.

(function () {
  // What a page may ask for, and the worker message each becomes. Nothing else is passed on.
  const REQUESTS: Record<string, (m: Record<string, unknown>) => Record<string, unknown>> = {
    GET_PUBKEY: () => ({ type: 'GET_PUBKEY' }),
    SIGN_IN: m => ({ type: 'SIGN_IN_REQUEST', challenge: m['challenge'] }),
    APPROVE: m => ({ type: 'APPROVE_REQUEST', request: m['request'] }),
  };

  async function onRequest(event: MessageEvent) {
    const reply = event.ports?.[0];
    if (!reply) return;
    const msg = event.data as Record<string, unknown> | null;
    const type = msg && typeof msg === 'object' ? msg['type'] : undefined;
    try {
      if (typeof type !== 'string' || !Object.hasOwn(REQUESTS, type)) {
        reply.postMessage({ error: 'Unknown request' });
        return;
      }
      const r = await chrome.runtime.sendMessage(REQUESTS[type](msg as Record<string, unknown>));
      reply.postMessage({ ...(r as object) });
    } catch (e) {
      reply.postMessage({ error: (e as Error).message });
    } finally {
      reply.close();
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
