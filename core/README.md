# keystone-core

Portable identity and signed credentials for Rust applications.

A developer adds `keystone-core` as a dependency and gets:
- **Passwordless sign-in** — users prove identity with a keypair, no password stored anywhere
- **Signed credentials** — issue tamper-proof role and permission records users carry with them
- **Verifiable anywhere** — any service can verify a credential without calling your server

---

## Installation

```toml
[dependencies]
keystone-core = "0.2"
```

A service that only verifies keys, passkeys and signed requests can leave out the P2P stack
(libp2p, tokio):

```toml
keystone-core = { version = "0.2", default-features = false }
```

Rust 1.87 or later.

---

## Core Concepts

### Identity

A Keystone identity is an Ed25519 keypair. There is no username, email, or password — the keypair *is* the identity.

```rust
use keystone_core::Identity;

// Generate a new identity
let identity = Identity::generate();

// The public key is the user's address — store this in your database
println!("{}", identity.public_key_hex());

// Save to disk, locked with a password — safe to store anywhere
identity.save_encrypted("/path/to/keystone.key", "user-password")?;

// Later — restore from disk with the same password
let identity = Identity::load_encrypted("/path/to/keystone.key", "user-password")?;

// Wrong password returns an error — the file is useless without it
```

**What `save_encrypted` does under the hood:**
1. Generates a random salt and nonce
2. Runs the password through Argon2id (slow by design — defeats brute force)
3. Encrypts the private key with AES-256-GCM
4. Writes `salt + nonce + ciphertext` to disk — 76 bytes total

The user never sees a hex string. The app calls `save_encrypted` on registration
and `load_encrypted` on login.

### Signing and Verification

Any piece of content can be signed. The signature proves:
1. The content came from the holder of a specific keypair
2. The content has not been modified since it was signed

> **Important for non-Rust integrations:** The signature is computed over
>
> ```text
> "keystone/v1/" || kind || 0x00 || lowercase_hex(blake3(utf8(content)))
> ```
>
> never over the raw content. `kind` says what the signature is for, from a
> closed list: `signin`, `request`, `approval`, `pair`, `file-offer`, `grant`,
> `revocation`, `follow`. The hex is the 64-character `content_hash`. Because
> the kind is inside the signed bytes, a signature made for one kind never
> verifies as another, whatever the content says. The verifier names the kind
> it expects; it is not read from the message.
>
> The preimage holds a zero byte. Sign and verify it as raw bytes: a signer
> that takes text, or a C string, may stop at the zero or change it. Getting
> the preimage wrong produces a valid-looking flow that fails verification
> with no obvious error. `test-vectors/domain_separation.json` has the exact
> bytes for every kind.
>
> **The old form.** Before 0.3.0 the signature covered the hex alone, with no
> kind. Verifiers say whether they still take it: `Legacy::Accept` during the
> changeover, `Legacy::Reject` after. See the changelog for the dates.
> Upgrade verifiers before signers.
>
> **Two key types.** An `author` of bare hex is Ed25519. An `author` starting
> `p256:` is ECDSA P-256 (the curve phone hardware and passkeys use): SHA-256,
> 33-byte compressed key, 64-byte `r || s` signature, low-S only. Shared test
> vectors for both are in the repo's `test-vectors/signed_message.json` (old
> form) and `test-vectors/domain_separation.json`.

```rust
use keystone_core::{Identity, Legacy, SignatureKind};

let identity = Identity::generate();

// Sign content as one kind of message
let signed = identity.sign_as(SignatureKind::SignIn, "hello world");

// Verify as that kind — works with just the public key, no private key needed
match signed.verify_as(SignatureKind::SignIn, Legacy::Reject) {
    Ok(_form) => println!("Valid"),
    Err(e) => println!("Invalid: {e}"),
}

// Serialize for storage or transmission
let json = signed.to_json()?;
let restored = SignedMessage::from_json(&json)?;
```

---

## Sign-In Integration

Keystone auth is a challenge/response flow. Your server never sees a password.

**How it works:**
1. User submits their public key
2. Your server issues a random challenge string
3. User signs the challenge with their private key
4. Your server verifies the signature against the stored public key
5. Issue your session token (JWT or otherwise)

**Step 1 — Store the user's public key on registration**

```sql
ALTER TABLE users ADD COLUMN keystone_public_key TEXT UNIQUE;
```

**Step 2 — Challenge endpoint**

```rust
use keystone_core::Identity;

// Generate a random challenge and store it temporarily (cache or DB)
// with a short TTL (e.g. 60 seconds)
let challenge = hex::encode(rand::random::<[u8; 32]>());
store_challenge(&user_id, &challenge).await?;

// Return it to the client
Ok(Json(json!({ "challenge": challenge })))
```

**Step 3 — Verify endpoint**

```rust
use keystone_core::{Identity, SignedMessage};

// Client sends back: { public_key, signed_challenge }
let signed: SignedMessage = serde_json::from_str(&body.signed_challenge)?;

// 1. Check the signed content matches the challenge you issued
let stored_challenge = get_challenge(&user_id).await?;
if signed.content != stored_challenge {
    return Err(AuthError::ChallengeMismatch);
}

// 2. Verify the signature
signed.verify()?;

// 3. Check the public key matches what's in your database
let user = db.get_user_by_public_key(&body.public_key).await?;

// 4. Issue your session token
let token = create_jwt(&user);
Ok(Json(json!({ "token": token })))
```

### Sign-in from the browser extension (bound to your site)

A bare signed challenge says nothing about where it was signed: a page on another site could
fetch your challenge, get it signed, and pass it on. The Keystone extension signs your origin
together with the challenge and the time (`iat`, its clock when the person approved), and you
check all three:

```js
// Your page. The challenge: 16 to 64 random bytes, lowercase hex, single use.
const signed = await window.keystone.signIn(challenge);   // a SignedMessage
await fetch('/auth/keystone', { method: 'POST', body: JSON.stringify(signed) });
```

```rust
use std::time::{SystemTime, UNIX_EPOCH};

use keystone_core::{Legacy, SignedMessage, verify_sign_in};

let signed: SignedMessage = serde_json::from_slice(&body)?;
// Your own origin, exactly as the browser shows it, the challenge you issued, and your
// clock in Unix seconds.
// Legacy::Accept also takes sign-ins from extensions that have not updated yet.
let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
let person = verify_sign_in(&signed, "https://desk.example.com", &stored_challenge, now,
                            Legacy::Accept)?;
mark_challenge_used(&stored_challenge).await?;
let user = db.get_user_by_public_key(&person.to_wire()).await?;
```

What the extension signed is `sign_in_content(origin, challenge, iat)`:

```json
{"kind":"keystone.signin","v":2,"origin":"https://desk.example.com","challenge":"…","iat":1800000000}
```

`verify_sign_in` refuses a sign-in signed more than 300 seconds before `now`
(`SIGN_IN_MAX_AGE_SECS`) or dated more than 60 seconds after it (`SIGN_IN_MAX_SKEW_SECS`). So
keep your server's clock right, and still mark each challenge used: the window bounds how long
a stolen sign-in is worth anything, and the single-use challenge is what stops a replay inside
it.

An extension that has not updated yet signs version 1 content, which has no `iat`.
`Legacy::Accept` still takes it, at any time; `Legacy::Reject` refuses it. Version 1 goes with
`Legacy::Accept` in release 0.4.0. Pass `Legacy::Reject` once your users' extensions write
version 2.

A page can also hand the extension a signed request (see Signed Requests):
`window.keystone.approve(signedRequest)` returns the approval. The extension refuses a request
for any origin but the page's own, and pins your service key on first use.

### Passkeys (no app needed)

Every phone browser can make a key in its own chip and unlock it with a fingerprint.
Keystone verifies those keys too. Drop `core/js/keystone-passkey.js` (no dependencies) into
your page:

```js
import { linkPasskey, signInWithPasskey } from './keystone-passkey.js';

// Link, once. Store the verified key and credentialId against your record.
const { credentialId, registration } = await linkPasskey({
  challenge, rpId: 'example.com', rpName: 'Front desk', userName: 'visitor-0001' });

// Check in. No username needed: the person picks their passkey.
const { credentialId, assertion } = await signInWithPasskey({ challenge, rpId: 'example.com' });
```

Send the result to your server. For a sign-in, add `author`: the stored `p256:…` key
for that `credentialId`.

```rust
use keystone_core::{WebAuthnAssertion, WebAuthnExpectations, WebAuthnRegistration};

let expected = WebAuthnExpectations {
    challenge: &challenge_bytes,          // 16+ random bytes, single use
    origin: "https://desk.example.com",   // your page's exact origin
    rp_id: "example.com",                 // the passkey's relying-party id
    require_user_verification: true,      // fingerprint, face or PIN
};

// Link, once: store linked.author.to_wire() ("p256:…") against your record.
let linked = registration.verify(&expected)?;

// Sign in: assertion.author is the stored key.
let passkey = assertion.verify(&expected)?;
```

`verify` checks the signature, challenge, origin, relying party and flags, and returns the
authenticator's `sign_count`. If a non-zero count fails to increase, the passkey may have been
copied; what to do then is your call.

On a shared computer, such as a front desk, pass `onPhone: true` to `linkPasskey` and
`signInWithPasskey`: the browser shows a QR for the person's phone, never keeps the passkey on
the desk computer, and waits 3 minutes instead of 1.

To tie a passkey approval to a signed request (below), use the request's
`passkey_challenge()` as the challenge. It is the Blake3 hash of the same preimage a key
would sign to approve (`passkey_challenge(SignatureKind::Approval, approval_content)`), 32
bytes, so the passkey is bound to the request, your service key, the purpose, and to being an
approval.

Synced passkeys (Google Password Manager, iCloud Keychain) are made in hardware but copied,
encrypted, to the person's other devices. A FIDO security key or card is the strictly
device-bound option.

---

## Signed Requests

A QR or link that just says "I am the front desk" can be faked. Instead, the service
signs every request with its own Keystone identity, and the person's approval signs that
exact request back:

```rust
use keystone_core::{Legacy, Purpose, ServiceRequest, verify_approval};

// Service: issue a request (valid for 2 minutes) and show it as a QR.
let request = ServiceRequest::new("Front desk", "https://desk.example.com",
                                  Purpose::CheckIn, None, now, 120)?;
let issued = request.sign(&desk_identity)?;

// Phone: check it, show the name, compare seen.service_key with the key pinned at first link.
let seen = ServiceRequest::verify(&issued, now, Legacy::Accept)?;
let approval = seen.approve(&person_identity)?;

// Service: check the approval against the request it issued, then mark the nonce used.
let ok = verify_approval(&approval, &issued, now, Legacy::Accept)?;
mark_used(&ok.nonce)?;               // each nonce must be accepted once
let person = ok.person;              // the approving key
```

A request can also say where the approval is sent. The relay and channel are then inside
what the service signed, so a QR or link cannot point the answer somewhere else:

```rust
let request = ServiceRequest::new("Front desk", "https://desk.example.com",
                                  Purpose::CheckIn, None, now, 120)?
    .with_reply("wss://relay.example.com/ws", "c0ffee00c0ffee00")?;
```

Both fields come together or not at all, and `verify` checks them as `with_reply` does. A
build older than 0.3.0 refuses a request that carries them.

To show a key to a person, use `key_fingerprint(&seen.service_key)`: a short form like
`2563 cb3f 89f7 31be 4116`. Show the fingerprint; pin and compare the whole key.

An approval cannot be reused for another request, another service or another purpose.
The service name is only a label: anyone can claim any name. Trust the service's key,
pinned the first time the person links.

---

## Pairing a New Device

A person who is signed in on one device adds another: the first shows a QR code, the second
scans it and shows a 6-digit code, and the person types that code into the first. The whole
protocol, what it defends against, and a checklist for services are in
[`docs/PAIRING.md`](../docs/PAIRING.md). A service's side is a `PairingSession`, a state
machine with no clock, randomness or storage of its own:

```rust
use keystone_core::{PairIssue, PairingSession};

// pair/init, after a sign-in verified with Legacy::Reject. `random` is 48 fresh bytes.
let issued = PairingSession::issue(
    &PairIssue {
        service: "Front desk",
        origin: "https://desk.example.com",
        relay: "wss://relay.example.com",
        account: "visitor-0001",
        init_key: &signed_in_key,
        lifetime_secs: 120,
    },
    &random,
    now,
)?;
let request = issued.request.sign(&desk)?;
// Store issued.session under issued.pairing_id. Answer with the pairing id, the signed
// request, and issued.claim_token, which is never stored and never logged.

// pair/claim: the existing device hands in the new device's claim. Nothing is added yet.
let claimed = session.claim(&claim_token, &claim, now, |key| key_is_on_any_account(key));

// pair/confirm: the code the person typed, and a confirmation signed by the first device.
let confirmed = session.confirm(&claim_token, &code, &confirm_sig, now);
// On Ok: in one transaction delete the session and add confirmed.new_key to the account,
// then send confirmed.event to the account's other devices.
```

After **every** call, accepted or refused, store the session again, or delete it once
`session.is_closed()`: a refusal may have counted a failure, and the third ends the pairing.

---

## Signed Credentials

A credential is a signed record that describes a role or permission. Your platform signs it — the user holds it — anyone can verify it.

**Your platform needs its own keypair:**

```rust
use keystone_core::Identity;

// Generate once, store the private key encrypted at rest
let platform = Identity::generate();
println!("Platform public key: {}", platform.public_key_hex());
// Publish the public key — it's how others verify your credentials
```

**Issue a credential:**

```rust
use keystone_core::Identity;
use serde_json::json;

let credential_content = json!({
    "subject":    user_public_key,
    "role":       "admin",           // or "editor", "viewer", etc.
    "platform":   "myapp.com",
    "issued_at":  unix_timestamp(),
}).to_string();

let credential = platform_identity.sign(&credential_content);
let credential_json = credential.to_json()?;

// Store it and/or return it to the user — they own it now
```

**Verify a credential on incoming requests:**

```rust
use keystone_core::SignedMessage;
use serde_json::Value;

// User presents their credential with the request
let credential = SignedMessage::from_json(&presented_credential)?;

// 1. Verify the signature — proves it came from your platform and wasn't modified
credential.verify()?;

// 2. Parse the content
let claims: Value = serde_json::from_str(&credential.content)?;

// 3. Check it was issued by your platform
assert_eq!(claims["platform"], "myapp.com");

// 4. Extract the role and allow/deny
let role = claims["role"].as_str().unwrap_or("viewer");
match role {
    "admin"  => allow_admin_action(),
    "editor" => allow_edit(),
    _        => deny(),
}
```

---

## Follow Graph

Keystone includes a signed social graph — who follows whom, cryptographically proven.

```rust
use keystone_core::follow::{create_follow, FollowStore};

let mut store = FollowStore::new();

// Create a signed follow record
let record = create_follow(&follower_identity, &followee_public_key);
store.add(record)?; // add() verifies the signature before accepting

// Retrieve all follow records
for record in store.all() {
    record.verify()?;
}
```

Follow records travel peer-to-peer — no central database required.

---

## Integration Patterns

### Rust sidecar (non-Rust backends)

If your main app is not Rust (SvelteKit, Django, Rails, etc.), run keystone-core
as a small Axum HTTP sidecar — a separate process/container on the internal network.
Your app calls it over HTTP, never exposes it publicly.

```
Browser  →  your app (SvelteKit/etc)  →  keystone sidecar (Rust/Axum, internal only)
                                              ↓
                                        challenge/verify endpoints
                                        SignedMessage::verify()
                                        session cookie issued on success
```

The sidecar handles only two things: issue challenges and verify signed responses.
Everything else (sessions, DB, business logic) stays in your main app.

In multi-tenant setups, run one sidecar container per client stack — each isolated,
each on its own internal Docker network.

### Browser-side key storage (JavaScript)

Replicate `save_encrypted` / `load_encrypted` using the browser's WebCrypto API:
- Argon2id (via a WASM port) + AES-256-GCM, same algorithm as the Rust implementation
- Store the encrypted blob in `localStorage` or `IndexedDB`
- Keys are device-bound — one keypair per device
- Enrol new devices via a one-time link from an already-authenticated session

### Running a node

`cargo run --bin node -- [key file] [--bootstrap <multiaddr>]`

The node finds peers on the local network (mDNS) by itself. To reach peers beyond it, give it
a bootstrap node with `--bootstrap` or the `KEYSTONE_BOOTSTRAP` environment variable: an
`/ip4/.../tcp/<port>/p2p/<peer id>` multiaddr. The bootstrap node doubles as a circuit relay
for nodes behind NAT. No address is compiled in. The key file defaults to `keystone.key`.

---

## What keystone-core Does Not Do (Yet)

| Feature | Status |
|---|---|
| Credential revocation | Not yet — you need a revocation list in your own DB |
| Key recovery | Not yet — losing the private key means losing the identity |
| Key rotation | Not yet — no protocol for migrating to a new keypair |
| Content encryption | Not yet — signing proves authenticity, not privacy |
| P2P file transfer | Planned — content layer in progress |
| QUIC transport | Planned — replacing TCP for mobile/unreliable networks |
| Nostr / NIP-01 compatibility | Planned |

---

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md) for the full build plan toward P2P file sharing and the economics layer.

---

## License

MIT
