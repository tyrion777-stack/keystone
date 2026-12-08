// Runs in MAIN world (same JS context as the page).
// Exposes window.keystone — the only surface sites interact with.
// Private key material never reaches this script.
//
// Signed results must reach the caller and no other script on the page. So nothing is sent
// over the window message bus except one hello: at document_start this script makes a
// MessageChannel and posts one end to content.ts (listening already; the manifest lists it
// first). Every request then gets its own MessageChannel, sent over that private port, and
// its answer comes back on the request's own port. Calls before content.ts confirms the
// handshake reject with "Keystone not ready".

(function () {
  if ((window as unknown as Record<string, unknown>)['keystone']) return;

  // The primitives this script calls, taken at load, before any page script runs, so a page
  // script that later replaces them cannot see requests or answers.
  const apply = Reflect.apply;
  const Channel = MessageChannel;
  const PromiseCtor = Promise;
  const ErrorCtor = Error;
  const freeze = Object.freeze;
  const defineProperty = Object.defineProperty;
  const windowPost = window.postMessage;
  const portPost = MessagePort.prototype.postMessage;
  const portClose = MessagePort.prototype.close;
  const setOnMessage = Object.getOwnPropertyDescriptor(MessagePort.prototype, 'onmessage')!.set!;
  const setTimer = setTimeout;
  const clearTimer = clearTimeout;
  const win = window;

  // An opaque origin ("null") cannot be named as a target; '/' means this window's own origin.
  const origin = window.location.origin;
  const target = origin && origin !== 'null' ? origin : '/';

  const boot = new Channel();
  let ready = false;
  apply(setOnMessage, boot.port1, [
    (e: MessageEvent) => {
      const d = e.data as Record<string, unknown> | null;
      if (d && d['__ks_ready'] === true) ready = true;
    },
  ]);
  apply(windowPost, win, [{ __ks_hello: true }, target, [boot.port2]]);

  function send(type: string, extra?: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!ready) return PromiseCtor.reject(new ErrorCtor('Keystone not ready'));
    return new PromiseCtor((resolve, reject) => {
      const ch = new Channel();
      const done = () => {
        clearTimer(timer);
        apply(portClose, ch.port1, []);
      };
      const timer = setTimer(() => {
        done();
        reject(new ErrorCtor('Keystone: request timed out'));
      }, 120_000);
      apply(setOnMessage, ch.port1, [
        (e: MessageEvent) => {
          done();
          const d = e.data as Record<string, unknown> | null;
          if (!d || typeof d !== 'object') reject(new ErrorCtor('Keystone: bad reply'));
          else if (d['error']) reject(new ErrorCtor(String(d['error'])));
          else resolve(d);
        },
      ]);
      try {
        apply(portPost, boot.port1, [{ ...extra, type }, [ch.port2]]);
      } catch (e) {
        done();
        apply(portClose, ch.port2, []);
        reject(e);
      }
    });
  }

  // A SignedMessage, as keystone-core reads it.
  interface SignedMessage {
    author: string;
    content: string;
    content_hash: string;
    signature: string;
  }

  function signedFrom(r: Record<string, unknown>): SignedMessage {
    const signed = r['signed'] as SignedMessage | undefined;
    if (!signed) throw new ErrorCtor((r['error'] as string) ?? 'Signing failed');
    return signed;
  }

  const keystone = freeze({
    isInstalled: true,
    version: '0.2.0',

    async getPublicKey(): Promise<string | null> {
      const r = await send('GET_PUBKEY');
      return (r['pubkey'] as string) ?? null;
    },

    // Sign in on this site. `challenge` is the service's single-use challenge: 16 to 64 bytes
    // of lowercase hex. The result is a SignedMessage naming this site and the time it
    // was signed; the service checks it with
    // keystone_core::verify_sign_in(signed, its origin, the challenge, its clock, legacy).
    async signIn(challenge: string): Promise<SignedMessage> {
      return signedFrom(await send('SIGN_IN', { challenge }));
    },

    // Answer a service's signed request (keystone_core::ServiceRequest). It must be for this
    // site. The result is the approval; the service checks it with verify_approval.
    async approve(request: SignedMessage): Promise<SignedMessage> {
      return signedFrom(await send('APPROVE', { request }));
    },
  });

  defineProperty(win, 'keystone', { value: keystone, writable: false, configurable: false, enumerable: true });
})();
