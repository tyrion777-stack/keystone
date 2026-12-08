import { ed25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import { argon2id } from '@noble/hashes/argon2';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { signingPreimage, type SignatureKind, type SignedMessage } from '../../wasm/js/keystone-core';

// --- Key generation & derivation ---

export function generateSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function getPublicKeyHex(seed: Uint8Array): string {
  return bytesToHex(ed25519.getPublicKey(seed));
}

export function seedFromHex(hex: string): Uint8Array {
  const bytes = hexToBytes(hex);
  if (bytes.length !== 32) throw new Error('Private key must be 32 bytes (64 hex chars)');
  return bytes;
}

// --- Signing ---
// The old form, with no kind. Mirrors the deprecated Identity::sign() in core/src/identity.rs:
//   1. Blake3 hash the challenge string
//   2. Hex-encode the hash
//   3. Ed25519 sign the hex string as UTF-8 bytes
// Nothing the extension signs for a page goes through this any more; signMessage does.

export function signChallenge(seed: Uint8Array, challenge: string): string {
  const hashBytes = blake3(new TextEncoder().encode(challenge));
  const hashHex = bytesToHex(hashBytes);
  const sig = ed25519.sign(new TextEncoder().encode(hashHex), seed);
  return bytesToHex(sig);
}

// A SignedMessage of one kind, as Identity::sign_as() in core makes it: the content, its Blake3
// hex, and the signature over "keystone/v1/" + kind + 0x00 + that hex. The kind is in the signed
// bytes, so the signature verifies as that kind of message and as no other.
export function signMessage(seed: Uint8Array, kind: SignatureKind, content: string): SignedMessage {
  const hashHex = bytesToHex(blake3(new TextEncoder().encode(content)));
  return {
    author: getPublicKeyHex(seed),
    content,
    content_hash: hashHex,
    signature: bytesToHex(ed25519.sign(signingPreimage(kind, hashHex), seed)),
  };
}

// --- Encrypted key storage ---
// The stored blob is base64 of one of these:
//   v1  salt(16) || nonce(12) || ct(48)            76 bytes  PBKDF2-SHA256, 300k iterations
//   v2  0x02 || salt(16) || nonce(12) || ct(48)    77 bytes  Argon2id, no additional data
//   v3  0x03 || salt(16) || nonce(12) || ct(48)    77 bytes  Argon2id, header as additional data
// The cipher is AES-256-GCM throughout. Only v3 is written. v1 and v2 are read once, to move
// the key to v3 (openStoredSeed). v2 was written only by an unmerged branch.
// Not the .keystone file format of keystone-core, which uses other Argon2id parameters.

// Argon2id: 64 MiB, 3 passes, 1 lane, a 32-byte key. Changing these makes every stored v2 and
// v3 blob unreadable: a change needs a new version byte.
export const ARGON2_PARAMS = Object.freeze({ m: 65536, t: 3, p: 1, dkLen: 32 });

// What `keyFormat` in storage says once the stored blob is v3.
export const KEY_FORMAT = 3;

const V1_LEN = 76;
const VERSIONED_LEN = 77;
const HEADER_LEN = 29; // version || salt || nonce

const WRONG_PASSWORD = 'Wrong password or corrupted key';

// The stored key is in a shape this build will not open. Not a wrong password: asking again
// cannot help.
export class KeyFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyFormatError';
  }
}

function decodeBlob(b64: string): Uint8Array {
  try {
    return Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  } catch {
    throw new KeyFormatError('Unknown key format');
  }
}

// Length first: a v1 blob starts with its random salt, so its first byte means nothing.
function versionOf(blob: Uint8Array): 1 | 2 | 3 {
  if (blob.length === V1_LEN) return 1;
  if (blob.length === VERSIONED_LEN && blob[0] === 0x02) return 2;
  if (blob.length === VERSIONED_LEN && blob[0] === 0x03) return 3;
  throw new KeyFormatError('Unknown key format');
}

export function keyBlobVersion(b64: string): 1 | 2 | 3 {
  return versionOf(decodeBlob(b64));
}

export async function encryptSeed(seed: Uint8Array, password: string): Promise<string> {
  const blob = new Uint8Array(HEADER_LEN + 48);
  blob[0] = 0x03;
  blob.set(crypto.getRandomValues(new Uint8Array(16)), 1);
  blob.set(crypto.getRandomValues(new Uint8Array(12)), 17);
  const header = blob.slice(0, HEADER_LEN);
  const key = await argon2Key(password, header.slice(1, 17), 'encrypt');
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: header.slice(17), additionalData: header },
      key,
      new Uint8Array(seed),
    ),
  );
  if (ct.length !== 48) throw new Error('Private key must be 32 bytes');
  blob.set(ct, HEADER_LEN);
  return btoa(String.fromCharCode(...blob));
}

// Opens a blob of any known version. The caller decides whether an old version is still
// acceptable: openStoredSeed is the one that reads storage's `keyFormat`.
export async function decryptSeed(b64: string, password: string): Promise<Uint8Array> {
  const blob = decodeBlob(b64);
  switch (versionOf(blob)) {
    case 1: {
      const key = await pbkdf2Key(password, blob.slice(0, 16));
      return open(key, blob.slice(16, 28), blob.slice(28));
    }
    case 2: {
      const key = await argon2Key(password, blob.slice(1, 17), 'decrypt');
      return open(key, blob.slice(17, HEADER_LEN), blob.slice(HEADER_LEN));
    }
    case 3: {
      const key = await argon2Key(password, blob.slice(1, 17), 'decrypt');
      return open(key, blob.slice(17, HEADER_LEN), blob.slice(HEADER_LEN), blob.slice(0, HEADER_LEN));
    }
  }
}

export interface StoredKey {
  encryptedSeed: string;
  // Absent until the blob is v3. Typed loosely because it comes straight from storage.
  keyFormat?: unknown;
}

export interface OpenedKey {
  seed: Uint8Array;
  // Present when storage should change. Write both fields in one `set`, or neither.
  migrated?: { encryptedSeed: string; keyFormat: typeof KEY_FORMAT };
}

// Opens the stored key with the password, and moves an older blob to v3.
//
// Once storage says keyFormat 3, an older blob is refused before the password is tried:
// otherwise someone able to write storage could put back a blob with the weaker key
// derivation, or one whose header is not authenticated.
//
// `migrated` is returned only after the new blob has been opened again with the same password
// and gave back the same seed, so a blob that cannot be read never replaces one that can. If
// that fails the key still opens and storage is left as it was.
export async function openStoredSeed(stored: StoredKey, password: string): Promise<OpenedKey> {
  const version = keyBlobVersion(stored.encryptedSeed);
  if (stored.keyFormat !== undefined && stored.keyFormat !== KEY_FORMAT) {
    throw new KeyFormatError('Unknown key format');
  }
  if (stored.keyFormat === KEY_FORMAT && version !== 3) {
    throw new KeyFormatError('The stored key is in an older key format than this browser last used. Refusing to open it.');
  }

  const seed = await decryptSeed(stored.encryptedSeed, password);
  if (version === 3) {
    return stored.keyFormat === KEY_FORMAT
      ? { seed }
      : { seed, migrated: { encryptedSeed: stored.encryptedSeed, keyFormat: KEY_FORMAT } };
  }

  try {
    const encryptedSeed = await encryptSeed(seed, password);
    const again = await decryptSeed(encryptedSeed, password);
    if (keyBlobVersion(encryptedSeed) !== 3 || !sameBytes(again, seed)) return { seed };
    return { seed, migrated: { encryptedSeed, keyFormat: KEY_FORMAT } };
  } catch {
    return { seed };
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function open(key: CryptoKey, nonce: Uint8Array, ct: Uint8Array, aad?: Uint8Array): Promise<Uint8Array> {
  const params: AesGcmParams = { name: 'AES-GCM', iv: new Uint8Array(nonce) };
  if (aad) params.additionalData = new Uint8Array(aad);
  try {
    return new Uint8Array(await crypto.subtle.decrypt(params, key, new Uint8Array(ct)));
  } catch {
    throw new Error(WRONG_PASSWORD);
  }
}

// Blocks its thread for a second or more: that is the cost a password guess has to pay.
async function argon2Key(password: string, salt: Uint8Array, use: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  const raw = argon2id(new TextEncoder().encode(password), salt, ARGON2_PARAMS);
  try {
    return await crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, [use]);
  } finally {
    raw.fill(0);
  }
}

async function pbkdf2Key(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(salt), iterations: 300_000, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}
