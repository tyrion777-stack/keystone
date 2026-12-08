// keystone-core's checks in JavaScript: the Rust code itself, compiled to WebAssembly
// (wasm/src/lib.rs), so the app and the extension verify exactly as services do.
//
// Every function is async: the module is compiled once, on first use.

import { WASM_BASE64 } from './keystone-core.wasm.generated';

export interface SignedMessage {
  author: string;
  content: string;
  content_hash: string;
  signature: string;
}

/**
 * What a request asks for. A 'pair' request (docs/PAIRING.md) is never approved: the new
 * device answers it with a pair claim.
 */
export type Purpose = 'link' | 'check-in' | 'sign' | 'pair';

/**
 * What a signature is for. It is part of the signed bytes, so a signature made for one kind
 * never verifies as another. The list is closed (core/src/identity.rs); there is no generic kind.
 */
export type SignatureKind =
  | 'signin'
  | 'request'
  | 'approval'
  | 'pair'
  | 'file-offer'
  | 'grant'
  | 'revocation'
  | 'follow';

export const SIGNATURE_KINDS: readonly SignatureKind[] = [
  'signin', 'request', 'approval', 'pair', 'file-offer', 'grant', 'revocation', 'follow',
];

/**
 * Whether a check still takes signatures in the old form, made over the content hash alone
 * with no kind. 'accept' is the default, for the changeover; 'reject' takes the new form only.
 */
export type Legacy = 'accept' | 'reject';

/** Which form a checked signature was in. 'legacy' only ever comes back under 'accept'. */
export type SignatureForm = 'domain' | 'legacy';

const SIGNING_DOMAIN = 'keystone/v1/';
const HASH_HEX = /^[0-9a-f]{64}$/;

/**
 * The bytes a key signs for content of this kind:
 *
 *   "keystone/v1/" || kind || 0x00 || contentHashHex
 *
 * where contentHashHex is the lowercase hex of blake3(utf8(content)), 64 characters. Ed25519
 * signs these bytes. They hold a zero byte, so sign them as bytes, never as text.
 *
 * Synchronous and with no dependencies: the caller hashes. Throws on a kind outside the list
 * or a hash that is not 64 lowercase hex characters.
 */
export function signingPreimage(kind: SignatureKind, contentHashHex: string): Uint8Array {
  if (typeof kind !== 'string' || !SIGNATURE_KINDS.includes(kind)) {
    throw new KeystoneCoreError('unknown signature kind');
  }
  if (typeof contentHashHex !== 'string' || !HASH_HEX.test(contentHashHex)) {
    throw new KeystoneCoreError('content hash must be 64 lowercase hex characters');
  }
  const head = SIGNING_DOMAIN + kind;
  const out = new Uint8Array(head.length + 1 + contentHashHex.length);
  // Everything here is ASCII, so one character is one byte.
  for (let i = 0; i < head.length; i++) out[i] = head.charCodeAt(i);
  out[head.length] = 0;
  for (let i = 0; i < contentHashHex.length; i++) out[head.length + 1 + i] = contentHashHex.charCodeAt(i);
  return out;
}

export interface ServiceRequest {
  kind: 'keystone.request';
  v: number;
  /** A label only. Trust the service key, pinned on first use, not the name. */
  service: string;
  origin: string;
  purpose: Purpose;
  nonce: string;
  issued_at: number;
  expires_at: number;
  payload?: string;
  /**
   * Where the answer goes: wss://host[:port][/path], or ws:// to localhost or 127.0.0.1.
   * Present exactly when `channel` is. Both are inside what the service signed; a relay or
   * channel from anywhere else is not part of the request.
   */
  relay?: string;
  /** The channel on `relay`: 8 to 128 of A-Z a-z 0-9 _ -. */
  channel?: string;
  /**
   * The pairing a 'pair' request opens: 16 bytes of lowercase hex. Present exactly when
   * `purpose` is 'pair', and then `channel` is the same string.
   */
  pairing_id?: string;
}

export interface VerifiedRequest {
  /** The key that signed the request, wire form. Compare with the key pinned for its origin. */
  serviceKey: string;
  request: ServiceRequest;
  hash: string;
  /**
   * What the person signs, as kind 'approval', to approve this request. `null` for a 'pair'
   * request, which cannot be approved.
   */
  approvalContent: string | null;
  /** The form the request's own signature was in. */
  form: SignatureForm;
}

/** A check failed. `message` says which; its wording is not stable. */
export class KeystoneCoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeystoneCoreError';
  }
}

interface Exports {
  memory: WebAssembly.Memory;
  ks_alloc(len: number): number;
  ks_free(ptr: number, len: number): void;
  ks_call(ptr: number, len: number): bigint;
}

let loading: Promise<Exports> | null = null;

function load(): Promise<Exports> {
  loading ??= (async () => {
    const bytes = Uint8Array.from(atob(WASM_BASE64), c => c.charCodeAt(0));
    const { instance } = await WebAssembly.instantiate(bytes, {});
    return instance.exports as unknown as Exports;
  })();
  return loading;
}

async function call(request: Record<string, unknown>): Promise<Record<string, unknown>> {
  const ex = await load();
  const input = new TextEncoder().encode(JSON.stringify(request));
  const ptr = ex.ks_alloc(input.length);
  new Uint8Array(ex.memory.buffer, ptr, input.length).set(input);
  // ks_call takes ownership of the input buffer. The answer is (pointer << 32) | length.
  const packed = ex.ks_call(ptr, input.length);
  const outPtr = Number(packed >> 32n);
  const outLen = Number(packed & 0xffff_ffffn);
  // Read after the call: memory may have grown, which replaces memory.buffer.
  const text = new TextDecoder().decode(new Uint8Array(ex.memory.buffer, outPtr, outLen));
  ex.ks_free(outPtr, outLen);
  const answer = JSON.parse(text) as { ok: boolean; error?: string } & Record<string, unknown>;
  if (!answer.ok) throw new KeystoneCoreError(answer.error ?? 'check failed');
  return answer;
}

/** Unix seconds now, as the checks expect. */
export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/**
 * Check a service's signed request: its signature, every field, and its time window. The
 * `request` that comes back has `relay` and `channel` when the service signed them, already
 * checked, and neither key when it did not.
 */
export async function verifyRequest(
  signed: SignedMessage,
  now = nowSeconds(),
  legacy: Legacy = 'accept',
): Promise<VerifiedRequest> {
  const a = await call({ op: 'verify_request', signed, now, legacy });
  return {
    serviceKey: a['service_key'] as string,
    request: a['request'] as ServiceRequest,
    hash: a['hash'] as string,
    approvalContent: (a['approval_content'] as string | undefined) ?? null,
    form: a['form'] as SignatureForm,
  };
}

/**
 * The text to sign to sign in at `origin` with `challenge`. `iat` is the time of signing, in
 * Unix seconds: the clock when the person approves, not when the page asked. Throws if any of
 * the three is malformed.
 */
export async function signInContent(origin: string, challenge: string, iat: number): Promise<string> {
  return (await call({ op: 'sign_in_content', origin, challenge, iat: wholeSeconds(iat) }))['content'] as string;
}

/**
 * A service's check of a sign-in, at `now` (Unix seconds). It must have been signed no more
 * than 300 seconds before `now` and be dated no more than 60 seconds after it. Returns the
 * person's key, wire form. To learn which form the signature was in, ask
 * `verifyAs(signed, 'signin')`.
 *
 * A sign-in whose content carries no time (version 1) passes only with `legacy` 'accept'.
 */
export async function verifySignIn(
  signed: SignedMessage,
  origin: string,
  challenge: string,
  now = nowSeconds(),
  legacy: Legacy = 'accept',
): Promise<string> {
  const a = await call({ op: 'verify_sign_in', signed, origin, challenge, now: wholeSeconds(now), legacy });
  return a['person'] as string;
}

/**
 * A time as core takes it: a whole number of seconds that JSON carries exactly. Anything else
 * is refused here, before JSON.stringify can turn it into `null`.
 */
function wholeSeconds(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new KeystoneCoreError('a time must be a whole number of Unix seconds');
  }
  return value;
}

/**
 * A service's check of an approval against the request it issued. `legacy` covers both
 * signatures; `form` is the approval's and `requestForm` the request's.
 */
export async function verifyApproval(
  approval: SignedMessage,
  issued: SignedMessage,
  now = nowSeconds(),
  legacy: Legacy = 'accept',
): Promise<{ person: string; purpose: Purpose; nonce: string; form: SignatureForm; requestForm: SignatureForm }> {
  const a = await call({ op: 'verify_approval', approval, issued, now, legacy });
  return {
    person: a['person'] as string,
    purpose: a['purpose'] as Purpose,
    nonce: a['nonce'] as string,
    form: a['form'] as SignatureForm,
    requestForm: a['request_form'] as SignatureForm,
  };
}

/**
 * Check a signature as one kind of message: the signature and the kind only, the content is
 * not read. Returns the form it was in; throws if it does not verify as that kind.
 */
export async function verifyAs(
  signed: SignedMessage,
  kind: SignatureKind,
  legacy: Legacy = 'accept',
): Promise<SignatureForm> {
  return (await call({ op: 'verify_as', signed, kind, legacy }))['form'] as SignatureForm;
}

/**
 * The fingerprint of a public key in wire form: the short form a person compares by eye,
 * like `2563 cb3f 89f7 31be 4116`.
 *
 *   f           = blake3("keystone/v1/key-fingerprint" || 0x00 || utf8(wireKey))
 *   fingerprint = lowercase hex of f[0..10], in 5 groups of 4 joined by single spaces
 *
 * Throws if `wireKey` is not a key in wire form (bare hex for Ed25519, `p256:` + hex for
 * P-256). It is 80 bits: show it, but pin and compare whole keys.
 */
export async function keyFingerprint(wireKey: string): Promise<string> {
  if (typeof wireKey !== 'string') throw new KeystoneCoreError('key must be a string');
  return (await call({ op: 'key_fingerprint', key: wireKey }))['fingerprint'] as string;
}

// --- Pairing a new device (docs/PAIRING.md) -------------------------------------------------
//
// Pairing takes signatures in the domain-separated form only: none of these has a `legacy`.
// WebAssembly has no randomness of its own, so each function that needs random bytes takes
// them from the caller. Draw them from crypto.getRandomValues, fresh for every call.

const HEX = '0123456789abcdef';

function toHex(bytes: Uint8Array, length: number, what: string): string {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new KeystoneCoreError(`${what} must be exactly ${length} bytes`);
  }
  let out = '';
  for (const b of bytes) out += HEX[b >> 4]! + HEX[b & 15]!;
  return out;
}

/** A claim that answers the pair request it was checked against. */
export interface VerifiedPairClaim {
  /** The new device's key, wire form: the key that signed the claim. */
  newKey: string;
  /** The claim's content hash. The code and the confirmation are made from it. */
  claimHash: string;
  /** The new key's fingerprint: what the existing device shows. */
  fingerprint: string;
}

/**
 * The new device: the text to sign, as kind 'pair', to claim the pairing that the pair request
 * `request` opens, for the device's own key `pubkey` (wire form). The request is checked first,
 * at `now`. `nonce` is 16 fresh random bytes.
 */
export async function pairContent(
  request: SignedMessage,
  pubkey: string,
  nonce: Uint8Array,
  now = nowSeconds(),
): Promise<string> {
  const a = await call({
    op: 'pair_content', signed: request, now, pubkey, nonce: toHex(nonce, 16, 'nonce'), ts: now,
  });
  return a['content'] as string;
}

/**
 * The existing device: check a claim opened from the relay against the pair request, at `now`.
 * It does not return the code. The existing device never shows the code: the person reads it
 * off the new device and types it in.
 */
export async function verifyPairClaim(
  claim: SignedMessage,
  request: SignedMessage,
  now = nowSeconds(),
): Promise<VerifiedPairClaim> {
  const a = await call({ op: 'verify_pair_claim', claim, signed: request, now });
  return {
    newKey: a['new_key'] as string,
    claimHash: a['claim_hash'] as string,
    fingerprint: a['fingerprint'] as string,
  };
}

/**
 * The new device: the 6-digit code to show for its own claim, from the claim's content hash
 * (the `content_hash` of the signed claim).
 */
export async function pairCode(claimHash: string): Promise<string> {
  return (await call({ op: 'pair_code', claim_hash: claimHash }))['code'] as string;
}

/**
 * The existing device: the text to sign, as kind 'pair', with the key it opened the pairing
 * with, to confirm the claim.
 */
export async function pairConfirmContent(pairingId: string, claimHash: string): Promise<string> {
  const a = await call({ op: 'pair_confirm_content', pairing_id: pairingId, claim_hash: claimHash });
  return a['content'] as string;
}

/**
 * The new device: seal its signed claim to `epk`, the one-time key from the QR code (32 bytes
 * of lowercase hex). Returns the envelope to send on the request's relay and channel.
 * `random` is 44 fresh random bytes, never used twice.
 */
export async function pairSeal(
  claim: SignedMessage,
  epk: string,
  pairingId: string,
  random: Uint8Array,
): Promise<string> {
  const a = await call({
    op: 'pair_seal', claim, epk, pairing_id: pairingId, random: toHex(random, 44, 'random'),
  });
  return a['envelope'] as string;
}

/**
 * The existing device: open an envelope from the relay with `esk`, the 32-byte X25519 secret
 * whose public key went into the QR code. Throws on anything not sealed to that key for this
 * pairing. The claim that comes out is not yet checked: run `verifyPairClaim` on it.
 */
export async function pairOpen(envelope: string, esk: Uint8Array, pairingId: string): Promise<SignedMessage> {
  if (typeof envelope !== 'string') throw new KeystoneCoreError('envelope must be a string');
  const a = await call({ op: 'pair_open', envelope, esk: toHex(esk, 32, 'esk'), pairing_id: pairingId });
  return a['claim'] as SignedMessage;
}

/**
 * A pairing as a service stores it between calls: opaque JSON. Store what each call hands
 * back, or delete the stored session when it hands back `null`.
 */
export type PairingSession = Record<string, unknown>;

/** Why a session refused a call. */
export type PairRefusal =
  | 'closed'
  | 'bad_token'
  | 'expired'
  | 'conflict'
  | 'bad_claim'
  | 'key_registered'
  | 'not_claimed'
  | 'wrong_code'
  | 'bad_confirm';

/** A call the session refused. The session may have counted a failure, or ended. */
export interface PairRefused {
  accepted: false;
  /** Store this in place of the old session. `null`: the pairing is over; delete it. */
  session: PairingSession | null;
  refusal: PairRefusal;
  /** In words. Its wording is not stable. */
  reason: string;
}

export interface PairIssued {
  /** Store this, keyed by `pairingId`. It holds the token's hash, never the token. */
  session: PairingSession;
  pairingId: string;
  /** For the existing device only. Never in the QR code, never stored, never logged. */
  claimToken: string;
  /** The pair request's text. Sign it as kind 'request' with the service's key, exactly as it is. */
  request: string;
}

/**
 * A service: open a pairing for `account`, whose device has just signed in with `initKey`.
 * `random` is 48 fresh random bytes; fewer, or more, is refused. `lifetimeSecs` is at most 120.
 */
export async function pairIssue(
  params: { service: string; origin: string; relay: string; account: string; initKey: string; lifetimeSecs?: number },
  random: Uint8Array,
  now = nowSeconds(),
): Promise<PairIssued> {
  const a = await call({
    op: 'pair_issue',
    service: params.service,
    origin: params.origin,
    relay: params.relay,
    account: params.account,
    init_key: params.initKey,
    lifetime_secs: params.lifetimeSecs ?? 120,
    random: toHex(random, 48, 'random'),
    now,
  });
  return {
    session: a['session'] as PairingSession,
    pairingId: a['pairing_id'] as string,
    claimToken: a['claim_token'] as string,
    request: a['request'] as string,
  };
}

function refused(a: Record<string, unknown>): PairRefused {
  return {
    accepted: false,
    session: a['session'] as PairingSession | null,
    refusal: a['refusal'] as PairRefusal,
    reason: a['reason'] as string,
  };
}

/**
 * A service: the existing device hands in a claim. `keyRegistered` says whether `claim.author`
 * already belongs to any account: look it up first. Nothing is added to the account here.
 * Whatever comes back, store `session` in place of the old one, or delete it if it is `null`.
 */
export async function pairClaim(
  session: PairingSession,
  claimToken: string,
  claim: SignedMessage,
  keyRegistered: boolean,
  now = nowSeconds(),
): Promise<({ accepted: true; session: PairingSession } & VerifiedPairClaim) | PairRefused> {
  if (typeof keyRegistered !== 'boolean') throw new KeystoneCoreError('keyRegistered must be said');
  const a = await call({
    op: 'pair_claim', session, claim_token: claimToken, claim, key_registered: keyRegistered, now,
  });
  if (a['accepted'] !== true) return refused(a);
  return {
    accepted: true,
    session: a['session'] as PairingSession,
    newKey: a['new_key'] as string,
    claimHash: a['claim_hash'] as string,
    fingerprint: a['fingerprint'] as string,
  };
}

/** A device was added. The service must tell the account's other devices. */
export interface DeviceAdded {
  account: string;
  fingerprint: string;
  at: number;
  origin: string;
}

/**
 * A service: the existing device confirms, with the code the person typed and the confirmation
 * it signed. On `accepted`, the pairing is over: in one transaction delete the stored session
 * and add `newKey` to the account, then send `event`. Otherwise store `session` in place of the
 * old one, or delete it if it is `null`.
 */
export async function pairConfirm(
  session: PairingSession,
  claimToken: string,
  code: string,
  confirmSig: SignedMessage,
  now = nowSeconds(),
): Promise<{ accepted: true; session: null; newKey: string; event: DeviceAdded } | PairRefused> {
  const a = await call({
    op: 'pair_confirm', session, claim_token: claimToken, code, confirm_sig: confirmSig, now,
  });
  if (a['accepted'] !== true) return refused(a);
  return { accepted: true, session: null, newKey: a['new_key'] as string, event: a['event'] as DeviceAdded };
}
