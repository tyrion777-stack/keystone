# Changelog

## Unreleased (0.3.0)

### Domain separation for every signature

Until now every signature covered the Blake3 hex of the content and nothing else. What kind
of message it was came only from the content, and each verifier had to remember to check.
Follow and revocation records carried no kind at all. So anything a key had signed could be
offered as any other message type its content happened to parse as.

Now the kind is in the signed bytes:

```text
"keystone/v1/" || kind || 0x00 || lowercase_hex(blake3(utf8(content)))
```

- `SignatureKind`: the closed list of kinds (`signin`, `request`, `approval`, `pair`,
  `file-offer`, `grant`, `revocation`, `follow`). There is no generic kind. `file-offer`
  and `grant` are reserved for messages still to come.
- `Identity::sign_as(kind, content)` signs; `SignedMessage::verify_as(kind, legacy)` verifies
  and returns the `SignatureForm` it found. The verifier names the kind; it is never read from
  the message. The wire format of `SignedMessage` is unchanged.
- `signing_preimage(kind, content)` gives the signed bytes, for keys held outside an
  `Identity`. It holds a zero byte: signers must take raw bytes, not text.
- `Legacy::{Accept, Reject}` says whether a verifier still takes the old form. A refused
  old-form signature is `InvalidSignature`; there is no new error variant.
- `passkey_challenge(kind, content)`: the Blake3 hash of the preimage, 32 bytes, for binding a
  passkey to a message of one kind.
- `verify_revocation(record, legacy)`: checks a revocation is signed as one, by the key it
  revokes.
- Vectors: `test-vectors/domain_separation.json`, `sign_in_domain.json`,
  `service_request_domain.json`, run in Rust, WebAssembly, the extension and the app. The
  existing vector files are unchanged and still pass with `Legacy::Accept`.

### A sign-in carries the time it was signed

A sign-in named the site and the challenge, but not when it was signed. How long a captured
one stayed good was up to each service: as long as it kept the challenge. Now the time is
inside the signature, and core checks it.

- Sign-in content **version 2** adds a required `iat`: the signer's clock when the person
  approved, in Unix seconds.
  `{"kind":"keystone.signin","v":2,"origin":…,"challenge":…,"iat":…}`
- `sign_in_content(origin, challenge, iat)` writes version 2. Nothing writes version 1 any
  more.
- `verify_sign_in(signed, origin, challenge, now, legacy)` takes the service's clock and
  refuses a sign-in more than `SIGN_IN_MAX_AGE_SECS` (300) old, or dated more than
  `SIGN_IN_MAX_SKEW_SECS` (60) ahead: `now - 300 <= iat <= now + 60`. The single-use
  challenge is still the service's to enforce; the window bounds how long a sign-in is worth
  stealing.
- **Version 1**, which has no time, is unchanged byte for byte and is taken only under
  `Legacy::Accept`, whatever form its signature is in. Under `Legacy::Reject` it is refused.
  It is removed with `Legacy::Accept` in 0.4.0 (see Removal).
- Version 2 is taken only in the domain-separated form, under either setting: it never
  existed in the old one.
- The extension builds the content when the person approves, not when the page asks, so `iat`
  is the time of signing however long the window stood open.
- Vectors: `test-vectors/sign_in_v2.json` (`gen_sign_in.py --v2`), run in Rust, WebAssembly,
  the extension and the app. `sign_in.json` and `sign_in_domain.json` are unchanged. Their
  cases are all version 1, so they pass as before with `Legacy::Accept`, and none of them
  passes with `Legacy::Reject`: the `valid_reject` column of `sign_in_domain.json` describes
  0.3.0 before this change, and `sign_in_v2.json` replaces it.

### Reply fields on a request, and key fingerprints

A signed request could not say where its answer goes, so the relay and channel travelled beside
it, in the QR or the link, where anyone could change them. Now they can be inside the signature:

- `ServiceRequest` has two optional fields, `relay` and `channel`, written after `payload`.
  Both are present or both are absent. `ServiceRequest::with_reply(relay, channel)` sets them.
- `relay` is `wss://host[:port][/path]`, or `ws://` to `localhost` or `127.0.0.1` (any port) for
  development; at most 512 bytes. The scheme and host are lowercase. No user info, query,
  fragment, escape or backslash. The path is empty or `/segment` one or more times, each segment
  of `A-Z a-z 0-9 . _ ~ -` and not `.` or `..`, with no `/` at the end (the channel is added
  after one).
- `channel` is 8 to 128 of `A-Z a-z 0-9 _ -`.
- Both are checked in `with_reply` and in `ServiceRequest::verify`, by the same code. A field
  that is `null` or not a string is refused.
- A request without them serializes byte for byte as before, and every existing vector file is
  unchanged. Signatures over requests already issued still match.
- `key_fingerprint(&PublicKey)`: the short form of a key that a person compares by eye,
  `blake3("keystone/v1/key-fingerprint" || 0x00 || utf8(wire(key)))`, the lowercase hex of its
  first 10 bytes in 5 groups of 4 joined by spaces (`2563 cb3f 89f7 31be 4116`). 80 bits: show
  it, but pin and compare whole keys.
- The WebAssembly interface: `verify_request` hands on `relay` and `channel` inside `request`;
  new op `key_fingerprint`. In JavaScript, `ServiceRequest.relay?` and `.channel?`, and
  `keyFingerprint(wireKey)`.
- Vectors: `test-vectors/service_request_reply.json` (`gen_service_request.py --form reply`)
  and `test-vectors/key_fingerprint.json` (`gen_key_fingerprint.py`), run in Rust and through
  the WebAssembly interface.

**Older verifiers refuse requests that carry reply fields.** `ServiceRequest` is read with
`deny_unknown_fields`, so a build older than 0.3.0 answers "unknown field `relay`" to any
request that names a reply. A service must not put reply fields in its requests until every
verifier that reads them (the app, the extension) is on 0.3.0. Requests without the fields are
read by old and new builds alike.

### Pairing a new device

The old way to add a device let whoever saw the QR code add a key of their own: the request
needed only the pairing id that the code carried, and the first to arrive won. The new protocol
is in [`docs/PAIRING.md`](../docs/PAIRING.md). In this crate:

- `Purpose::Pair` and `ServiceRequest::pairing_id`. A pair request carries a `pairing_id` (16
  bytes of hex; no other request may), a nonce of exactly 32 bytes, a relay, and its
  `pairing_id` as channel; it lives at most `MAX_PAIR_LIFETIME_SECS` (120) and is never taken in
  the old signature form. `ServiceRequest::new_pair` builds one from a nonce the caller draws.
- A pair request cannot be approved: `VerifiedRequest::approve`, `approval_content` and
  `passkey_challenge` return an error for one, and `verify_approval` refuses an approval offered
  for one.
- `pair` (new module): `pair_content` and `verify_pair_claim` for the new device's claim,
  signed as `SignatureKind::Pair`; `pair_code`, the 6-digit code made from the claim's hash;
  `pair_confirm_content` and `verify_pair_confirm` for the confirmation the existing device
  signs; `seal_pair_claim` and `open_pair_envelope`, which carry the claim past the relay
  (X25519, HKDF-SHA256, AES-256-GCM).
- `PairingSession`: the service's side as a state machine that serializes with serde and takes
  the time and its random bytes from the caller. `issue`, `claim`, `confirm`, `cancel`; refusals
  are `PairRefusal`. A confirmed pairing gives the new key and a `DeviceAdded` event.
- Token and code comparisons are constant time (`subtle`, now a direct dependency).
- `KeystoneError::Pairing(String)`.
- The WebAssembly interface: `pair_content`, `verify_pair_claim`, `pair_code`,
  `pair_confirm_content`, `pair_issue`, `pair_claim`, `pair_confirm`, `pair_open`, `pair_seal`.
  Random bytes come from the caller, as hex, and any other length is refused. In JavaScript:
  `pairContent`, `verifyPairClaim`, `pairCode`, `pairConfirmContent`, `pairIssue`, `pairClaim`,
  `pairConfirm`, `pairOpen`, `pairSeal`; `Purpose` gains `'pair'` and `ServiceRequest` gains
  `pairing_id?`.
- Vectors: `test-vectors/pairing.json` (`gen_pairing.py`, in Python, with none of this crate's
  code), for Ed25519 and P-256 phone keys, run in Rust, through the WebAssembly interface, in
  the extension and in the app. Attack tests: `core/tests/pairing_attacks.rs`.

The extension and the app do not pair this way yet; until they do they refuse a pair request
rather than show it as something to approve. **A build older than 0.3.0 refuses a pair request**
(unknown purpose, unknown field), so nothing old can be talked into answering one.

### Breaking

- `KeystoneError` is `#[non_exhaustive]`: a `match` on it needs a `_` arm. New kinds of error
  can then be added without another breaking release.
- `Purpose` has a new variant, `Pair`, and `ServiceRequest` a new public field, `pairing_id`.
  A `match` on `Purpose` needs a new arm; a `ServiceRequest` built field by field needs
  `pairing_id: None`.
- In JavaScript, `VerifiedRequest.approvalContent` is `string | null`: `null` for a pair
  request. The WebAssembly `verify_request` leaves `approval_content` out for one.
- `verify_sign_in`, `ServiceRequest::verify`, `verify_approval` and `FollowStore::add` take a
  `legacy: Legacy` argument. Pass `Legacy::Accept` to keep taking what you take today.
- `sign_in_content` takes `iat` and `verify_sign_in` takes `now`, both Unix seconds:
  `sign_in_content(origin, challenge, iat)`, `verify_sign_in(signed, origin, challenge, now,
  legacy)`. A service's clock must be within the window of its users' clocks: a browser more
  than 60 seconds fast or 300 seconds slow cannot sign in. With `Legacy::Reject`, a sign-in
  from an extension that still writes version 1 is refused.
- `ServiceRequest::sign`, `VerifiedRequest::approve`, `create_follow` and `create_revocation`
  now sign in the new form. A verifier older than 0.3.0 rejects what they produce.
- `VerifiedRequest::passkey_challenge` changed. It was the request's content hash; it is now
  `passkey_challenge(SignatureKind::Approval, approval_content)`. A passkey approval started
  before the upgrade and finished after it fails: the two sides computed different
  challenges. The person asks again. Random service challenges for passkey sign-in and link
  are unchanged.
- Nodes older than 0.3.0 reject new-form follow and revocation records. A bootstrap node has
  to be rebuilt from 0.3.0 before it serves records made by 0.3.0 nodes.
- `Identity::sign` and `SignedMessage::verify` are deprecated. Their behaviour and bytes are
  unchanged: the old form only.
- The WebAssembly interface (`wasm/`): every check takes an optional `legacy` (`"accept"`, the
  default, or `"reject"`; anything else is an error answer) and answers with `form`. New op
  `verify_as`. In JavaScript, `signMessage` in the app and the extension takes the kind:
  `signMessage(seed, kind, content)`.
- The WebAssembly `sign_in_content` needs `iat` and `verify_sign_in` needs `now`. In
  JavaScript: `signInContent(origin, challenge, iat)` and `verifySignIn(signed, origin,
  challenge, now, legacy)`, where `now` defaults to the clock. `legacy` moved from the fourth
  argument to the fifth.

### Upgrade order: verifiers before signers

A verifier on 0.3.0 with `Legacy::Accept` takes both forms. A signer on 0.3.0 produces only the
new one. So upgrade every verifier first (services, their sidecars, bootstrap nodes), then the
signers (the extension, the app, nodes). Signing in with the app's old bare-challenge codes
(`ks_sign`, `ks_add_device`) is not affected: those stay in the old form until the flows are
replaced.

### Removal

In release 0.4.0, and not before 2027-03-08:

- `Legacy::Accept` stops taking old-form signatures for sign-ins, requests, approvals and
  follows. Old-form follow records are dropped.
- Sign-in content version 1, which carries no time, goes with it: every sign-in must then be
  version 2, with an `iat` inside the window.
- `Identity::sign` is removed. (`SignedMessage::verify` stays, deprecated, in 0.4.)

Old-form **revocations are accepted for good**: refusing one would bring a revoked key back.
Verifiers of revocations keep passing `Legacy::Accept`.

### Also in this release

- **Sign-in bound to a site** (`sign_in`): `sign_in_content(origin, challenge, iat)` is what a
  browser signs; `verify_sign_in(signed, origin, challenge, now, legacy)` is what the service
  checks. A signature made on one site fails on every other. Vectors:
  `test-vectors/sign_in.json` (version 1) and `sign_in_v2.json`.
- `VerifiedRequest::approval_content`: the text to sign to approve a request, for a key held
  outside an `Identity` (a browser extension, a phone app).

## 0.2.0

Everything here is new since 0.1.2. Signatures made by 0.1.x keep verifying: the bare-hex
Ed25519 form is unchanged.

### Sign-in without the app
- **P-256 keys** (`key::PublicKey`, `key::Algorithm`): a key in a phone's secure chip or a
  security key. Wire form `p256:<33-byte compressed point, hex>`; bare hex stays Ed25519.
  `SignedMessage::verify` accepts both. Low-S signatures only.
- **Passkeys (WebAuthn)** (`webauthn`): `WebAuthnRegistration::verify` and
  `WebAuthnAssertion::verify` check a browser passkey against challenge, origin and RP id,
  with no CBOR and no attestation. Pair with `js/keystone-passkey.js` on the page.
- **Signed service requests and bound approvals** (`request`): a service signs what it is
  asking for (`ServiceRequest`); the person's approval is bound to that exact request, service
  key and purpose (`VerifiedRequest::approve`, `verify_approval`).

### Network and content
- Content-addressed file transfer with chunking and resume (`content`); remote chunk
  parameters are bounded and content hashes validated before any filesystem use.
- X25519 envelope encryption for private files (`encryption`).
- DHT revocation records (`follow::create_revocation`, `RevocationRecord`).
- QUIC alongside TCP; circuit relay and DCUtR through the bootstrap node.
- DHT identity lookup by Keystone public key.
- The `node` binary takes its bootstrap node from `--bootstrap` or `KEYSTONE_BOOTSTRAP`;
  none is compiled in.

### Features
- `network` (default): the P2P stack (libp2p, tokio) and the command-line programs. With
  `default-features = false` you get keys, signing, passkeys, signed requests, content and
  encryption with no networking in the build.

### Breaking
- `KeystoneError` has new variants: `UnsupportedAlgorithm`, `WebAuthn`, `Request`. An
  exhaustive `match` on it needs new arms.
- Minimum Rust 1.87 (`rust-version`). With `network` on, current libp2p dependencies need 1.88.

All signing paths are pinned by the shared vectors in `test-vectors/` in the repository.
