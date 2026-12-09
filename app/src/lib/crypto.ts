import { ed25519 } from '@noble/curves/ed25519.js';
import { blake3 } from '@noble/hashes/blake3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { signingPreimage, type SignatureKind, type SignedMessage } from '../../../wasm/js/keystone-core';

export function generateSeed(): Uint8Array {
	return crypto.getRandomValues(new Uint8Array(32));
}

export function getPublicKeyHex(seed: Uint8Array): string {
	return bytesToHex(ed25519.getPublicKey(seed));
}

export function seedFromHex(hex: string): Uint8Array {
	const bytes = hexToBytes(hex);
	if (bytes.length !== 32) throw new Error('Must be 64 hex characters (32 bytes)');
	return bytes;
}

// The old form, with no kind: blake3(challenge) → hex → ed25519.sign(utf8(hex), seed), as the
// deprecated Identity::sign() in keystone-core does.
//
// Only for the old ks_sign code, which carries a bare challenge: the services that issue it
// verify exactly these bytes, so they must not change until that flow is retired. Never use it for anything else; everything else is signed with signMessage.
export function signBareChallengeLegacy(seed: Uint8Array, challenge: string): string {
	const hashHex = bytesToHex(blake3(new TextEncoder().encode(challenge)));
	return bytesToHex(ed25519.sign(new TextEncoder().encode(hashHex), seed));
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
		signature: bytesToHex(ed25519.sign(signingPreimage(kind, hashHex), seed))
	};
}

// Sealing and opening the stored key is in key-blob.ts.
