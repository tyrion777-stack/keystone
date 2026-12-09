# Keystone — Security & Privacy Hardening Plan

This document identifies every known weakness in the current Keystone design,
explains why it matters, and describes the fix with an implementation approach.

---

## 1. IP / Location Exposure in P2P Mode

### Problem
When two peers connect directly, both parties see each other's IP address.
When a peer announces itself to the Kademlia DHT, its IP is stored in
routing tables visible to any node querying the DHT. The bootstrap node
sees the IP of every peer that connects to it.

This is not a flaw specific to Keystone — BitTorrent, IPFS, and every
other P2P protocol has the same property. But it is a real exposure.

### Why it matters
IP address reveals approximate location (city level). In adversarial
environments — censorship, targeted surveillance — this is a meaningful risk.

### Does not affect client-server integrations
If a platform uses keystone-core purely for auth (challenge/response over
HTTPS), users connect only to the platform's server. No P2P connection is
made and no IP is exposed beyond what a normal web app exposes.
Location leakage is a P2P-layer concern only.

### Fix — Relay Nodes
A relay node sits between two peers. Neither peer connects directly to the
other — both connect to the relay, which forwards traffic. Neither side
learns the other's IP.

```
Peer A  →  relay.keystone.network  →  Peer B
           (neither A nor B sees the other's IP)
```

**Implementation approach:**
- libp2p has a built-in `relay` protocol (`libp2p-relay`)
- Peers that cannot reach each other directly (NAT, firewall) use a relay
- Relay nodes can be run by anyone — decentralised, no single point of failure
- Add `relay` to `KeystoneBehaviour` in `network.rs`

**Complexity:** Medium. libp2p relay is well-documented.

---

## 2. Public Key Linkability

### Problem
Your public key is your identity. If you use the same keypair on every
platform, every app that uses Keystone can see it's the same person.
An observer can build a cross-platform profile of you — which apps you
use, how often, who you interact with.

Portable identity and traceable identity are the same thing by default.

### Fix — Per-App Subkeys (HD Key Derivation)

> **Open owner decision D3 (not decided).** `TASKS.md` deferred per-app subkeys; this
> plan ranks them priority 2. The recommendation, not yet approved, is per-site
> *connect* approval now (a site sees the public key only after the user approves it)
> and per-site subkeys later as a ticket of their own. See `TASKS.md`, D3.

Derive a unique keypair per application from a single master keypair,
using a deterministic derivation function (similar to BIP32 in Bitcoin).

```
Master keypair  (never shared, never transmitted)
    ↓
App-specific seed  =  BLAKE3(master_private_key + app_domain)
    ↓
App keypair  (different per app, but all controlled by master key)
```

You have one identity. Each platform sees a different public key.
No platform can correlate you with another platform without your consent.
But you can prove all subkeys belong to the same master — selectively,
when you choose to link accounts.

**Implementation approach:**
- Add `Identity::derive_subkey(domain: &str) -> Identity` method
- Use BLAKE3 keyed hash of master private key bytes + domain string as seed
- Subkey is a full Ed25519 keypair, used exactly like a regular identity

**Complexity:** Low. A few lines of crypto code.

---

## 3. No Content Encryption

### Problem
Keystone signs content to prove authenticity and integrity.
It does not encrypt content.

Any signed message transmitted between peers or stored on a server
is readable by anyone who intercepts or accesses it. Signing proves
it came from you — it does not hide what you said.

### Fix — X25519 Key Exchange + AES-256-GCM Encryption

Ed25519 keys (signing) and X25519 keys (encryption) are related but
separate. Add an encryption keypair alongside the signing keypair.

```
Alice wants to send Bob a private message:

1. Alice has Bob's X25519 public key
2. Alice performs Diffie-Hellman: shared_secret = Alice_private × Bob_public
3. Alice encrypts content with AES-256-GCM using shared_secret
4. Only Bob can decrypt — Bob_private × Alice_public = same shared_secret
5. Alice signs the encrypted payload with her Ed25519 key
   → proves it came from Alice AND is unreadable to anyone else
```

**Implementation approach:**
- Add `x25519-dalek` dependency
- Add `encryption_public_key_hex()` and `encrypt_for(recipient_pubkey, content)` to `Identity`
- Add `decrypt(ciphertext)` to `Identity`
- Wire into the request-response protocol for private peer messages

**Complexity:** Medium. Well-understood crypto, good Rust libraries available.

---

## 4. No Credential Revocation

### Problem
Once a signed credential is issued, there is no built-in way to
invalidate it. A leaked or compromised credential is valid forever.

If a user's keypair is stolen, the attacker can use all credentials
issued to that key indefinitely.

### Fix — DHT Revocation Records

Publish a signed revocation notice to the Kademlia DHT when a key
or credential is compromised. Any platform verifying credentials
checks the DHT for revocations before accepting.

```
Revocation record content:
{
  "revoked_key": "<public_key>",
  "reason":      "compromised",
  "revoked_at":  <timestamp>,
  "successor":   "<new_public_key>"   // optional
}

Signed by: the key being revoked (proves the owner is revoking it)
           OR by the platform that issued the credential
```

**Implementation approach:**
- Add `RevocationRecord` to `protocol.rs`
- On `FollowStore` and credential verification — check DHT for revocation before accepting
- Store revocation records in `kad::Behaviour` under the key's hash
- Platforms maintain a local revocation cache with TTL

**Complexity:** Medium. DHT is already running, just need to define the record type.

---

## 5. No Forward Secrecy

### Problem
All content signed with a keypair is permanently attributable to that key.
If the private key leaks in the future, an adversary can retroactively
attribute every signed message you ever sent.

### Fix — Session Keys

Generate a fresh temporary keypair for each session. Sign session
content with the session key. Sign the session key itself with the
master key to prove it belongs to you.

```
Master key   →  signs  →  session key (valid for this connection only)
Session key  →  signs  →  all messages in this session

Session key is discarded after the session ends.
If master key leaks later, past session content cannot be decrypted
or linked — the session keys no longer exist.
```

**Implementation approach:**
- Add `Identity::new_session_key() -> (Identity, SignedMessage)` — returns a
  fresh ephemeral keypair and a master-signed certificate binding it
- Recipients verify the certificate before trusting session signatures
- Session keys are in-memory only, never persisted

**Complexity:** Medium.

---

## 6. Cross-Device Sync

### Problem
A Keystone identity lives on one device. If you log into a site on
your phone, you cannot use the same identity on your laptop without
manually copying the private key file — which is insecure if done naively.

### Fix — Encrypted Key Backup + Sync Protocol

**Backup:**
Wrap the private key with Argon2id + AES-256-GCM using a user-chosen
password. The encrypted blob can be stored anywhere — cloud, USB, email —
and is useless without the password.

```
encrypted_key = AES-256-GCM(
    key    = Argon2id(password, salt),
    data   = private_key_bytes
)
```

The phone app and the browser extension seal the key the same way, as the v3 blob
(`app/src/lib/key-blob.ts`, `extension/src/crypto.ts`), pinned by
`test-vectors/key_blob_v3.json`:

```
blob = 0x03 || salt(16) || nonce(12) || AES-256-GCM(key, nonce, seed, aad = the 29 bytes before)
key  = Argon2id(password, salt, 64 MiB, 3 passes, 1 lane)
```

The app saves it as a backup file (`app/src/lib/backup-file.ts`), through the system file
picker, after asking for the app password again and for a backup password of at least 12
characters:

```
{"keystone":"key-backup","v":3,"pubkey":"<64 hex>","blob":"<base64 of the 77-byte blob>"}
```

A file is read strictly: exactly these fields, at most 4 KiB, and the key inside must be the
`pubkey` it names. What the app wrote before v3 (Argon2id at 32 MiB, no additional data) is
still opened once, to move the key into the vault below, and never written or exported.

**On the phone: the vault.** The app keeps the key in a vault of its own native code
(`app/android/…/SeedVault.java`), not in the WebView. `app/src/lib/vault.ts` is the only module
that stores or loads the key; `app/README.md` has the details and the device checks.

```
noBackupFilesDir/vault.json   {"format":1,"pubkey":…,"pw":{iv,ct},"bio":{iv,ct}}

pw.ct   = AES-256-GCM(keystone.vault.pw.v1,  v3 blob,      aad = "keystone-vault-v1\0pw\0"  + pubkey)
bio.ct  = AES-256-GCM(keystone.vault.bio.v1, 32-byte key,  aad = "keystone-vault-v1\0bio\0" + pubkey)
```

- `keystone.vault.pw.v1`: an Android Keystore key with no authentication. The v3 blob under it
  is still sealed with the app password (Argon2id); the Keystore layer means a copy of the
  file taken off the phone cannot be attacked at all.
- `keystone.vault.bio.v1`: a Keystore key that needs a strong (Class 3) biometric for every
  use and is destroyed when a fingerprint or face is added. Only present if the person turned
  biometric unlock on. No PIN or pattern of the phone unlocks it; the app password is the
  fallback.
- Both keys are in StrongBox where the phone has one, otherwise in the TEE.
- The unlocked key is in memory only, is overwritten with zeros on lock, and the app locks
  60 seconds after it goes to the background and after 5 minutes idle.
- A key an earlier build kept in the WebView's `localStorage` is moved into the vault at the
  first unlock, and deleted from `localStorage` only after the vault has been read back.
  After that, anything under the old `localStorage` names is deleted unread.
- The app's data is excluded from Android backup and device transfer, screenshots are
  blocked, and plugin calls are not logged.

**What this does not cover (accepted, recorded here):**

- **A lost or stolen phone.** Until revocation exists (`HARDWARE_KEYS_PLAN.md`, stage 5) a
  key cannot be withdrawn. Whoever has the phone still needs the app password or the
  owner's biometric, and the Keystore keys cannot be copied off it, but there is no way to
  tell services to stop trusting the key. The person's remedy today is a backup file and a
  new identity. Accepted until stage 5.
- **Backups made before backups were turned off.** Builds before the no-backup change
  allowed Android backup, and kept the password-sealed blob in `localStorage`. A cloud
  backup or a device-transfer copy made then may still hold that blob (the app's v2:
  Argon2id 32 MiB, and passwords could be as short as 8 characters). Nothing in the app can
  reach or delete such a copy. It is protected only by the password it was sealed with; a
  person who used a weak password then should make a new identity.
- **The WebView's own files.** After the move, the old `localStorage` entries are removed
  and the WebView's stored data is cleared, but the WebView's storage is a log that it
  compacts when it chooses: the old password-sealed blob may stay on the phone's disk for a
  while. It is inside the app's private directory and still sealed.
- **A rooted or compromised phone while the app is unlocked.** The key is an Ed25519 seed in
  the WebView's memory while unlocked, and it crosses from native code as a string, which
  JavaScript cannot overwrite. Keys that never leave the chip are stage 6.
- **Phones with no secure hardware.** The Keystore keys are then software keys of the
  system. The home screen says so.
- **The password slot needs no biometric.** Anyone who can run code as the app on this
  phone can read the v3 blob and guess passwords against it at Argon2id's cost. That is the
  same protection the blob had before; the vault adds that it cannot be done off the phone.

**Sync — two approaches:**

Option A: **QR code / local transfer**
- Device A displays a QR code containing the encrypted key blob
- Device B scans it, prompts for password, decrypts locally
- No server involved, no network exposure
- Simple to implement, good enough for most users

Option B: **P2P sync over Keystone**
- Device A and Device B are both running Keystone nodes (e.g. on the same local network via mDNS)
- Device A encrypts the key for Device B using X25519 (see fix #3)
- Transmits over the encrypted P2P channel
- Device B decrypts and stores locally
- Requires fix #3 (content encryption) to be implemented first

**Implementation approach:**
- Add `Identity::to_encrypted_blob(password: &str) -> Vec<u8>`
- Add `Identity::from_encrypted_blob(blob: &[u8], password: &str) -> Result<Identity>`
- Add `argon2` and `aes-gcm` dependencies (argon2 already planned)
- QR code generation can be a thin CLI tool or app feature

**Complexity:** Low for encrypted blob. Medium for P2P sync.

---

## 7. Hardware Binding (WebAuthn Integration)

### Problem
The Keystone private key is software-stored bytes. A fully compromised
device (malware, physical access) can extract it. There is no hardware
barrier between an attacker and the key.

### Fix — WebAuthn / Secure Enclave Integration

Use the platform's hardware secure enclave (Apple Secure Enclave,
Windows TPM, Android StrongBox) to generate and store the keypair.
The private key is generated inside the hardware and physically
cannot be exported — not even by the OS.

```
User opens app → biometric prompt (Face ID / fingerprint)
              → secure enclave signs the Keystone challenge internally
              → private key never enters software
```

For web platforms, the browser WebAuthn API exposes this same hardware
through a standard interface.

**Implementation approach:**
- On mobile/desktop apps: use platform SDK (iOS Security framework,
  Android Keystore, Windows CNG) to generate Ed25519 key in hardware
- For web: use WebAuthn (navigator.credentials.create) to generate
  a hardware-backed keypair, use it for Keystone challenge/response
- keystone-core library remains unchanged — it works with any Ed25519
  keypair regardless of where it's stored
- The app layer handles key generation and storage, keystone-core
  handles signing and verification

**Complexity:** High — platform-specific native code required.
  Highest priority for any production-facing user-facing app.

---

## Priority Order

| Fix | Impact | Complexity | Priority |
|---|---|---|---|
| Encrypted key backup (cross-device sync) | High | Low | **1 — do now** |
| Per-app subkeys (linkability) | High | Low | **2** (open: D3 in `TASKS.md`) |
| DHT revocation | High | Medium | **3** |
| Content encryption (X25519) | Medium | Medium | **4** |
| Relay nodes (IP exposure) | Medium | Medium | **5** |
| Session keys (forward secrecy) | Medium | Medium | **6** |
| WebAuthn / hardware binding | Very high | High | **7 — before public launch** |

---

## Cross-Platform Admin

Keystone does not automatically propagate admin roles across platforms.
Each platform independently controls its own permissions. The same keypair
is recognised on every platform where it has been registered — but the
role granted is per-platform.

**Pattern for a developer who runs multiple platforms:**

```rust
// In each platform's config or first-run setup:
const ADMIN_PUBLIC_KEY: &str = "your_master_public_key_hex_here";

// On login, after verifying the challenge signature:
if verified_public_key == ADMIN_PUBLIC_KEY {
    grant_role("admin");
}
```

Same key, all platforms recognise it, each grants its own roles.

**Future: cross-platform trust (chain of trust)**
Platform A can issue a signed credential saying "this key is a trusted admin."
Platform B can choose to accept credentials signed by Platform A's key.
This is a PKI (Public Key Infrastructure) model — buildable on top of
Keystone's existing SignedMessage primitive, not yet formalised.
