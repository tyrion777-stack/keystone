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

export type Purpose = 'link' | 'check-in' | 'sign';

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
}

export interface VerifiedRequest {
  /** The key that signed the request, wire form. Compare with the key pinned for its origin. */
  serviceKey: string;
  request: ServiceRequest;
  hash: string;
  /** What the person signs, as kind 'approval', to approve this request. */
  approvalContent: string;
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
    approvalContent: a['approval_content'] as string,
    form: a['form'] as SignatureForm,
  };
}

/** The text to sign to sign in at `origin` with `challenge`. Throws if either is malformed. */
export async function signInContent(origin: string, challenge: string): Promise<string> {
  return (await call({ op: 'sign_in_content', origin, challenge }))['content'] as string;
}

/**
 * A service's check of a sign-in. Returns the person's key, wire form. To learn which form the
 * signature was in, ask `verifyAs(signed, 'signin')`.
 */
export async function verifySignIn(
  signed: SignedMessage,
  origin: string,
  challenge: string,
  legacy: Legacy = 'accept',
): Promise<string> {
  return (await call({ op: 'verify_sign_in', signed, origin, challenge, legacy }))['person'] as string;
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
