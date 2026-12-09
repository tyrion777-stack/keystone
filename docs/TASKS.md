# Keystone — Task List by Phase

**Phase numbers.** The phases in this file (1 to 7) are the only phase numbers in the
docs. Other docs refer to them: payments are Phase 7 everywhere. `docs/PLAN.md` counts
its own *steps*, and `docs/HARDWARE_KEYS_PLAN.md` its own *stages*; neither is a phase.

---

## Phase 1 — Foundation ✓ DONE
*Goal: prove the primitives work*

- [x] Ed25519 keypair generation
- [x] Sign any content → SignedMessage wire format
- [x] Verify signatures offline, anywhere
- [x] Blake3 content hashing
- [x] Encrypted key storage (Argon2id + AES-256-GCM)
- [x] JSON serialization for wire transport
- [x] 8 tests passing

---

## Phase 2 — Network ✓ DONE
*Goal: peers find each other and exchange signed data*

- [x] TCP transport with Noise encryption and Yamux multiplexing
- [x] mDNS — zero-config local peer discovery
- [x] Kademlia DHT — distributed peer routing
- [x] Follow records travel peer-to-peer and verify on receipt
- [x] Bootstrap node live (address passed with `--bootstrap`, not compiled in)
- [x] Internet-wide peer discovery working
      (The code supports it. As of 2026-12-08 the running bootstrap node is not
      reachable from the internet, and it predates relay support.)
- [x] Published on crates.io (v0.2.0) and GitHub

---

## Phase 3 — Identity on the Network ✓ DONE
*Goal: your keypair IS your presence on the network — not a random peer ID*

- [x] Node loads identity from disk on startup (not a throwaway keypair)
- [x] Node announces Keystone public key via the identify protocol
- [x] DHT stores public key → network address mapping
      (look someone up by their public key, not just a peer ID)
- [x] Follow records served by a node are tied to its real identity
- [x] DHT revocation records
      (publish signed notice when a key is compromised — verifiers check before accepting)
- [ ] Per-app subkeys — OPEN owner decision D3 (see below)
      This entry deferred them; SECURITY_AND_PRIVACY_PLAN.md ranks them priority 2.
      The case first made for deferring: Subkeys fragment Joe's identity —
      his follow graph no longer travels automatically between platforms, which
      breaks the core promise ("enter the network once, be part of it everywhere").
      The privacy problem subkeys solve (platforms cross-correlating users) is
      real but better addressed through selective disclosure in Phase 5, not
      identity fragmentation. Subkeys remain the right answer for high-risk users
      (activists, whistleblowers) — not the default for Joe, Pete, or Maria.

### D3 — Per-site keys or one key with per-site approval (OPEN, owner decision)

Not decided. The docs disagree:

- This file deferred per-app subkeys (identity fragmentation, above).
- `SECURITY_AND_PRIVACY_PLAN.md` ranks per-app subkeys **priority 2** (linkability).
- The 2026-12-08 audit (finding M3: every site gets the public key silently) argues
  for doing something now.

**Recommendation (not yet approved):** per-site *connect* approval now — a site gets
the public key only after the user approves that site — and per-site subkeys later, as
a ticket of their own. Until the owner decides, neither is scheduled as decided work.

---

## Phase 4 — Content Layer ✓ DONE
*Goal: files stored and retrieved by hash — no server, no URL that can break*

- [x] ContentStore — store blobs by Blake3 hash on disk
- [x] Publish content to DHT (hash → peer address mapping)
- [x] Query content by hash — retrieve from any peer holding it
- [x] Send arbitrary files between peers
- [x] Chunked transfer for large files — dynamic chunk size, pre-allocated,
      any-order writes, Blake3 verified on completion
- [x] Resume interrupted transfers — .meta sidecar tracks ChunkState per chunk,
      restart requests only Pending chunks
- [x] Latency benchmark vs plain HTTP
      Results (loopback, release, 3-trial median):
        100 KB : Keystone  0.4 MB/s | HTTP 136 MB/s   — handshake dominates
        1 MB   : Keystone  2.5 MB/s | HTTP 1026 MB/s  — handshake still dominates
        10 MB  : Keystone 26.7 MB/s | HTTP 1244 MB/s  — 2% of raw TCP
        50 MB  : Keystone 75.6 MB/s | HTTP 1368 MB/s  — 6% of raw TCP
      HTTP is unencrypted loopback (kernel memory-copy speed, not real-world).
      Key finding: connection setup (Noise XX + Yamux + multistream) costs ~250ms.
      QUIC's 1-RTT handshake will close most of the gap on small files.
      Throughput at 50 MB (75 MB/s) already exceeds typical internet bandwidth.

---

## Phase 5 — Transport & Security Hardening ← CURRENT
*Goal: production-grade performance and privacy*

- [x] QUIC transport (TCP kept as fallback, nodes now listen on both)
      Benchmark results vs TCP (loopback, release, 3-trial median):
        100 KB : TCP  0.5 MB/s → QUIC  1.0 MB/s  (2× faster,  handshake wins)
        1 MB   : TCP  2.6 MB/s → QUIC  5.8 MB/s  (2.25× faster)
        10 MB  : TCP 29.5 MB/s → QUIC 31.8 MB/s  (1.08× faster)
        50 MB  : TCP 67.4 MB/s → QUIC 95.9 MB/s  (1.42× faster)
      QUIC wins hardest on small files (handshake is ~2× cheaper than
      Noise XX + Yamux + multistream negotiation). Throughput also wins at
      50 MB because QUIC's stream multiplexing has less head-of-line blocking.
- [x] Relay nodes (neither peer exposes their IP to the other)
      Bootstrap node acts as circuit relay server. Regular nodes request a reservation
      on startup. DCUtR attempts hole-punch to direct QUIC; falls back to relayed traffic.
- [ ] Session keys (forward secrecy — past messages safe if key leaks later)
- [ ] Content encryption in transfers (X25519 — signing proves authenticity, encryption proves privacy)
      The library is done: `core/src/encryption.rs` (`encrypt_for`, `decrypt`) does
      envelope encryption — random content key per file, wrapped per-recipient via
      ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM — with unit tests. Each
      Identity carries an X25519 keypair; old key files load cleanly (X25519 derived
      from the Ed25519 seed).
      **Not wired in:** nothing outside `encryption.rs` calls it. The content store,
      the chunk protocol and `node` send and store plaintext, and the X25519 key is not
      in the DHT records. See `RELAY_AND_ENCRYPTION_PLAN.md` Part 2.
- [ ] Key rotation protocol (migrate to new keypair if compromised)
- [ ] Cross-device sync (encrypted key blob via QR code or P2P)
- [ ] WebAuthn / hardware binding (key lives in device secure enclave)
- [ ] Multiple bootstrap nodes (redundancy — no single point of failure)

---

## Browser Extension ← NEXT
*Goal: `window.keystone` on every page — sign in anywhere, no accounts*

Located at `extension/` (TypeScript, Vite + crxjs MV3).
Build: `cd extension && npm run build` → load `dist/` unpacked in Chrome.

- [x] Key vault — Argon2id + AES-256-GCM in `chrome.storage.local` (v3 blob; older
      PBKDF2 blobs move to it on the next unlock)
- [x] Session unlock — seed cached in `chrome.storage.session` for 30 min
- [x] `window.keystone.connect()` / `getPublicKey()` — the public key, only for a site the
      person has connected: a site that is not connected opens a "Connect" approval window
      first. `isInstalled` and `version` are undefined until then. The popup lists the
      connected sites, each with Disconnect.
- [x] `window.keystone.signIn(challenge)` — signs text the extension builds, naming the
      page's real origin and the challenge; returns a `SignedMessage`. There is no
      `sign()`: the extension never signs text a page chose.
- [x] `window.keystone.approve(request)` — answers a service's signed request for this
      page's own origin, from the key the site pinned.
- [x] Private page channel — requests and signed results go over a per-request
      `MessageChannel`, not the window message bus, so other scripts on the page cannot
      read them; `window.keystone` is read-only and frozen.
- [x] Approval popup — every request opens it; shows requesting origin + challenge,
      password prompt when locked, approve/deny. Wrong password shows inline error,
      does not close. Nothing in it takes focus, and Approve works only after the window
      has been shown and focused for 1 s (a switch away restarts the second), so a key
      the person meant for the site cannot approve. Escape denies.
- [x] Popup UI — setup flow (import existing key hex or generate new),
      backup prompt for generated keys, lock/unlock, pubkey display with copy.
- [x] New passwords: at least 12 characters (Unicode code points), checked in the popup
      and in the worker, with a strength meter. Keys stored under an older, shorter
      password still unlock.
- [x] Backup key masked by default, with Reveal and Copy; cleared on Continue and
      when the popup closes.
- [ ] Change password (so older passwords under 12 characters can be replaced), issue #34
- [x] Icons (16/48/128px)
- [ ] Import from .keystone file (Argon2id compat) — Layer 3
- [ ] Cross-device sync via QR export/import — Layer 3

---

## Phone App
*Goal: the same key on the phone, approving what a service's screen asks for*

Located at `app/` (SvelteKit + Capacitor, Android). Build and device checks: `app/README.md`.

- [x] Key vault — the key sealed with the app password (v3 blob), encrypted again by an
      Android Keystore key (StrongBox where present, else the TEE), in a file outside every
      backup. Nothing of the key is in the WebView's storage; a key an older build kept in
      `localStorage` moves into the vault at the next unlock and is then deleted there.
- [x] Biometric unlock (optional) — a strong biometric for every unlock, through the system
      prompt; turned off by the system when the phone's fingerprints or face change, then
      offered again after a password unlock. The app password always works.
- [x] Lock wipes the key from memory; auto-lock 60 s after the app goes to the background
      and after 5 min idle.
- [x] Backup file (v3, shared with the extension), saved and opened through the system file
      picker; new passwords at least 12 characters.
- [x] No Android backup or device transfer, no screenshots, no plugin logging.
- [ ] The vault and the biometric prompt checked on a rooted emulator and on real phones
      (the procedure is in `app/README.md`); Android build and tests in CI.
- [ ] Change password.
- [ ] Revocation of a lost phone's key (`HARDWARE_KEYS_PLAN.md`, stage 5).
- [ ] Keys made in the chip (`HARDWARE_KEYS_PLAN.md`, stage 6); iPhone.

---

## Phase 6 — Ecosystem
*Goal: Keystone identities work everywhere, not just Keystone apps*

- [ ] Nostr NIP-01 compatibility
      (Keystone identities interoperable with the entire Nostr ecosystem)
- [ ] JavaScript SDK
      (web apps get everything without writing Rust — wraps sidecar pattern,
       WebCrypto key storage, WebAuthn unlock)
- [ ] Cross-platform trust / chain of trust
      (Platform A issues credentials that Platform B can verify and trust)
- [ ] Credential revocation API for platform developers

---

## Phase 7 — Economics Layer
*Goal: portable reputation and value — no platform owns it*

- [ ] Signed credentials as transferable tokens
- [ ] Pay-to-follow, paid content — verifiable without a payment processor
- [ ] Lightning Network integration for payments (keeps identity layer clean)
- [ ] Portable reputation — follow graph and credentials travel with you
- [ ] Creator monetisation primitives

---

## Live Integrations

| App | Type | Status |
|---|---|---|
| First production app | SvelteKit + Rust sidecar, multi-tenant | Production |
| A quiz app | Rust/Axum, signed score credentials | Planned |

---

## Infrastructure

| Thing | Status |
|---|---|
| Bootstrap node | Live (address in config, not in the code) |
| Peer ID | 12D3KooWCruYnFTDrFoNPtHpaGPcWm4NvfzjyS7uVqWCBimievS2 |
| crates.io | keystone-core v0.2.0 |
| GitHub | github.com/tyrion777-stack/keystone (the crate inside it is `keystone-core`) |
