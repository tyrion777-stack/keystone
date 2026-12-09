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
//
// window.keystone is on every page, but it tells a site that Keystone is installed, and which
// version, only once the person has connected that site: until content.ts reports
// `connected: true` over the private port, `isInstalled` and `version` are undefined.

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

  const VERSION = '0.2.0';
  const boot = new Channel();
  let ready = false;
  // Has the person connected this site? Only content.ts's word, over the private port, or a
  // key or signature the person approved for this page, makes it true.
  let connected = false;
  apply(setOnMessage, boot.port1, [
    (e: MessageEvent) => {
      const d = e.data as Record<string, unknown> | null;
      if (d && d['__ks_ready'] === true && !ready) {
        ready = true;
        void refreshStatus();
      }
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

  async function refreshStatus(): Promise<void> {
    try {
      connected = (await send('GET_STATUS'))['connected'] === true;
    } catch {
      connected = false;
    }
  }

  // A call the person answers. If it gave a result, the person approved it, and that connects
  // the site. If it failed, the site may have been disconnected meanwhile: ask.
  async function approved<T>(type: string, extra: Record<string, unknown> | undefined, read: (r: Record<string, unknown>) => T): Promise<T> {
    let result: T;
    try {
      result = read(await send(type, extra));
    } catch (e) {
      if (ready) void refreshStatus();
      throw e;
    }
    connected = true;
    return result;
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

  function keyFrom(r: Record<string, unknown>): string {
    const pubkey = r['pubkey'];
    if (typeof pubkey !== 'string' || !pubkey) throw new ErrorCtor('Keystone could not give the public key');
    return pubkey;
  }

  const keystone = freeze({
    // Both undefined until the person has connected this site.
    get isInstalled(): true | undefined {
      return connected ? true : undefined;
    },
    get version(): string | undefined {
      return connected ? VERSION : undefined;
    },

    // Ask the person to connect this site. Resolves with their public key once they approve,
    // and at once if the site is connected already; rejects if they say no.
    connect(): Promise<string> {
      return approved('GET_PUBKEY', undefined, keyFrom);
    },

    // The person's public key. A site that is not connected yet is asked about first, as
    // with connect().
    getPublicKey(): Promise<string> {
      return approved('GET_PUBKEY', undefined, keyFrom);
    },

    // Sign in on this site. `challenge` is the service's single-use challenge: 16 to 64 bytes
    // of lowercase hex. The result is a SignedMessage naming this site and the time it
    // was signed; the service checks it with
    // keystone_core::verify_sign_in(signed, its origin, the challenge, its clock, legacy).
    // Approving a sign-in connects the site.
    signIn(challenge: string): Promise<SignedMessage> {
      return approved('SIGN_IN', { challenge }, signedFrom);
    },

    // Answer a service's signed request (keystone_core::ServiceRequest). It must be for this
    // site. The result is the approval; the service checks it with verify_approval.
    approve(request: SignedMessage): Promise<SignedMessage> {
      return approved('APPROVE', { request }, signedFrom);
    },
  });

  defineProperty(win, 'keystone', { value: keystone, writable: false, configurable: false, enumerable: true });
})();
