// Test helper: the old signature form, with no kind, as the deprecated Identity::sign() in
// core/src/identity.rs made it: Ed25519 over the hex of blake3(challenge). The extension no
// longer has this in its own code; tests keep it to show that nothing signs this form.
import { ed25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';

export function signChallenge(seed: Uint8Array, challenge: string): string {
  const hashHex = bytesToHex(blake3(new TextEncoder().encode(challenge)));
  return bytesToHex(ed25519.sign(new TextEncoder().encode(hashHex), seed));
}
