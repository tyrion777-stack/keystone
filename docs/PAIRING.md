# Pairing a new device

How a person adds a second device to an account they are already signed in to, and what a
service must do to offer it safely. The code is `core/src/pair.rs`; the shared vectors are
`test-vectors/pairing.json`; the attacks it is tested against are
`core/tests/pairing_attacks.rs`.

The example service throughout is a front desk at `https://desk.example.com`.

## Who takes part

| | |
|---|---|
| **E** | The existing device: signed in to the account, for example a browser with the extension. |
| **S** | The service. |
| **P** | The new device: a phone with a key of its own, Ed25519 or P-256. |
| **R** | The relay that carries P's answer to E. It is not trusted. |

## What it defends against

- **A photographed QR code.** Whoever sees the code E shows learns everything in it. That
  must not be enough to add a device.
- **A relay that reads, keeps, delays and changes what it carries**, and sends messages of its
  own.
- **A page or person replaying** any message of an earlier pairing.
- **A signature made for something else** offered as a pairing message.

It does not defend against someone who holds E unlocked: that person is the account. It does
not hide that a pairing is happening.

## The flow

Endpoints: `POST {origin}/api/auth/keystone/pair/{init|claim|confirm|cancel}`.

```text
E                               S                         R                P
│── sign in (kind signin) ─────>│                         │                │
│── pair/init ─────────────────>│                         │                │
│<─ pairing_id, claim_token, ───│                         │                │
│   signed pair request         │                         │                │
│                                                                          │
│   QR code: the signed request and a one-time key epk ═══════════════════>│
│                                                                          │  checks the request,
│                                                         │<── envelope ───│  signs a claim, seals
│<──────────────────── envelope ──────────────────────────│                │  it to epk, shows a
│  opens it, checks the claim                                              │  code and its own
│── pair/claim (token, claim) ─>│  Issued -> Pending                       │  key's fingerprint
│  shows the new key's fingerprint
│  and asks for the code        the person reads the code off P and types it into E
│── pair/confirm (token, code, ─>│  adds the key, deletes the pairing,
│   signed confirmation)         │  tells the account's other devices
```

### 0. E signs in

E gets a challenge and signs `sign_in_content(origin, challenge, iat)` as kind `signin`. S runs
`verify_sign_in(…, now, Legacy::Reject)`, which takes only a sign-in that carries its time. The key that signed in is the pairing's **init key**.

### 1. S opens the pairing

`PairingSession::issue` takes 48 fresh random bytes `r` and gives:

- `pairing_id`: `hex(r[0..16])`.
- `claim_token`: `hex(r[16..48])`. It goes to E in the answer to `pair/init` and nowhere else:
  never into the QR code, never into a log. S stores only `blake3` of its 32 bytes.
- `request`: a `ServiceRequest` with purpose `pair`, which S signs as kind `request`.

A pair request is an ordinary signed request with tighter rules, all checked by
`ServiceRequest::verify`:

| Field | Rule |
|---|---|
| `purpose` | `pair` |
| `pairing_id` | required; 16 bytes of lowercase hex. Forbidden on every other purpose. |
| `nonce` | exactly 32 bytes of lowercase hex: `blake3("keystone/v1/pair-nonce" \|\| 0x00 \|\| r)` |
| `relay`, `channel` | both required; `channel` equals `pairing_id` |
| `expires_at` | at most `issued_at + 120` (`MAX_PAIR_LIFETIME_SECS`) |
| `payload` | forbidden |
| signature | the domain-separated form only, even where old-form requests are still accepted |

A pair request cannot be approved: `VerifiedRequest::approve`, `approval_content` and
`passkey_challenge` refuse it, and `verify_approval` refuses an approval offered for one.

E checks the request before showing anything: it verifies; its origin is the tab's origin; its
purpose is `pair`; its service key is the key pinned for this origin; its relay is the relay
pinned for this origin. See [Trust on first use](#trust-on-first-use).

E then makes a one-time X25519 key pair `(esk, epk)`. `esk`, the token and the `pairing_id`
stay in the extension's background worker.

### 2. The QR code

```json
{"type":"ks_pair","v":1,"request":<the signed request>,"epk":"<64 hex>"}
```

Nothing else. Where the answer goes is inside the signed request. Where the relay gives the
phone a room secret, the code also carries it, as `"relaySecret"` or under the relay's own name
`"room"` (64 lowercase hex); the secret only lets P into the room the signed relay and channel
name, so it need not be signed.

The same code can travel as a link, the way the app takes signed requests: the request as
base64url JSON in `request`, with `epk` (and `relaySecret` or `room`) beside it, in the fragment
of the https App Link or the query of `keystone://sign`.

#### The room on the relay

The signed request's `channel` is the `pairing_id`, which S picked, and P answers only there:
it opens `{relay}/{pairing_id}`. So the room must have that id. Before it shows the code, E
asks the relay named in the signed request for exactly that room (`relay/src/lib.rs`):

```text
POST {relay's origin}/rooms      {"room":"<pairing_id>"}
201  {"room":"<pairing_id>","desktop_secret":"<64 hex>","phone_secret":"<64 hex>","expires_in":<s>}
```

- The body is that one field and nothing else: exactly 32 lowercase hex, which a `pairing_id`
  always is. Anything else is `400`.
- The relay makes both secrets itself, fresh for this room. E keeps `desktop_secret`, joins
  the room as the desktop, and puts `phone_secret` in the code as `relaySecret`.
- An id that is live, or was asked for before and has not yet expired, is `409`: a pairing's
  room is opened once. E treats `409` as a failed pairing and starts again from `pair/init`;
  it never joins a room it did not open.
- A room asked for by id stays on the relay until it expires, even after its answer is
  delivered, and counts toward the relay's limits until then. By default that is 8 rooms per
  address at a time, each for 5 minutes.

Naming the room gives nothing away. Only S and E know the `pairing_id` before the room
exists, so nobody else can ask for it first; whoever sees the code later finds the id taken,
and the id without a secret opens nothing. The worst a holder of the `pairing_id` can do at
the relay is make a pairing fail.

### 3. P claims

P verifies the request (domain-separated form only), that it is a pair request and in time,
and its service key and relay against its own pins. When the person approves, P builds the
claim with `pair_content`:

```json
{"kind":"keystone.pair","v":1,"origin":"…","pairing_id":"…","challenge":"<request nonce>",
 "request":"<request content hash>","pubkey":"<P's key, wire form>",
 "nonce":"<16 fresh random bytes, hex>","ts":<unix seconds>}
```

Exactly these fields, in at most 1024 bytes. P signs it as kind `pair`: a `SignedMessage`
whose `author` is `pubkey`.

P seals the signed claim to `epk` with `seal_pair_claim`:

```text
envelope  = {"v":1,"e":<P's one-time X25519 public key, hex>,"iv":<12 bytes, hex>,"ct":<hex>}
k         = HKDF-SHA256(ikm  = X25519(e_secret, epk),
                        salt = utf8(pairing_id),
                        info = "keystone/v1/pair-envelope" || e || epk,   e and epk as 32 raw bytes
                        L    = 32)
ct        = AES-256-GCM(k, iv, plaintext, aad = utf8(pairing_id)), with the 16-byte tag at the end
plaintext = {"author":…,"content":…,"content_hash":…,"signature":…}   the signed claim, as JSON
```

The envelope is at most 4096 bytes. P sends it to `channel` on `relay`, and shows the **code**
and **its own key's fingerprint**.

#### What the app does as P

- It takes a `ks_pair` code with exactly the fields above and `v` 1; any other field, and
  any relay or channel outside the signed request, is refused. The old `ks_add_device` code is
  refused outright, and a pair request inside an ordinary `ks_request` code is never shown as
  something to approve.
- It verifies the request with old-form signatures refused, and checks that its purpose is
  `pair` and that it has not expired by the phone's own clock. Core allows a phone 60 seconds
  of clock skew past `expires_at`; the app does not, because its claim's `ts` would then be
  past `expires_at` and S would refuse the claim anyway. A release build refuses a relay on
  `localhost` or `127.0.0.1`.
- It pins the service key and the relay per origin, the first time it approves a request or
  makes a pairing for that origin. A different key is blocked with nothing to approve. A
  different relay under the same key is shown, old and new, and Approve stays off until the
  person ticks that they expected it; the new relay is then remembered. A pin from before
  relays were pinned gains the relay at the next pairing.
- On Approve it checks all of that again, then builds the claim (`pairContent`, with 16 bytes
  from `crypto.getRandomValues`), signs it as kind `pair` and seals it (`pairSeal`, with 44
  fresh random bytes). The frame it sends on the relay is the envelope itself, byte for byte,
  after the room's `ks_join` when the code carried a secret. Only a 1000 close counts as
  delivered.
- Before Approve the screen shows the origin, "Add this phone to your account on" it, the
  service key's fingerprint, this phone's own key fingerprint and the time left. Once the
  envelope is delivered it shows the code with "Type this code on your other device", beside
  this phone's own fingerprint, which the other device shows for the key it is adding.

### The code and the fingerprint

```text
claim_hash  = lowercase_hex(blake3(utf8(claim content)))
d           = blake3("keystone/v1/pair-code" || 0x00 || ascii(claim_hash))
code        = u64_be(d[0..8]) mod 1_000_000, as 6 decimal digits with leading zeros
f           = blake3("keystone/v1/key-fingerprint" || 0x00 || utf8(wire(pubkey)))
fingerprint = lowercase_hex(f[0..10]), in 5 groups of 4 joined by spaces
```

`pair_code` and `key_fingerprint`. **Only P shows the code.** E shows the new key's
fingerprint and an input for the code; it never shows the code itself. A person who types what
P shows has compared the two devices; a person asked "do these match?" tends to say yes.

### 4. E hands in the claim

E opens the envelope (`open_pair_envelope`) and checks the claim (`verify_pair_claim`). What
does not open or does not check is dropped and never reaches S. Then E posts
`{pairing_id, claim_token, claim}` and S runs `PairingSession::claim`, which checks, in order:

1. the token, by its hash, in constant time. A failure is counted;
2. that the pairing has not expired (`now <= expires_at`);
3. that nothing has been claimed yet. A second claim is `Conflict` (answer 409) and replaces
   nothing;
4. the claim: signed as kind `pair` in the domain-separated form; `author` equals `pubkey` in
   its one wire spelling; `origin`, `pairing_id`, `challenge` and `request` are the issued
   ones; `ts` is inside `[issued_at − 60, expires_at]`;
5. that the key belongs to no account yet: the service's own lookup.

Only then does the pairing move from `Issued` to `Pending`. **Nothing is added to the account
here.**

### 5. E confirms

The person types the code from P into E. E posts `{pairing_id, claim_token, code, confirm_sig}`,
where `confirm_sig` is a `SignedMessage`, signed as kind `pair` by the init key, over
`pair_confirm_content`:

```json
{"kind":"keystone.pair-confirm","v":1,"pairing_id":"…","claim":"<claim_hash>"}
```

A claim and a confirmation are both kind `pair`, but their JSON `kind` differs and neither
parses as the other.

S runs `PairingSession::confirm`: the token; the expiry; that a claim is pending; the code, in
constant time; the confirmation's signature, key, pairing and claim. Every failure is counted.
On success S, in one transaction, deletes the pairing and adds the key; then it tells the
account's other devices (`DeviceAdded`).

`pair/cancel` with the token ends the pairing.

### What the extension does as E

The code is `extension/src/pairing.ts` (the checks), `pair-relay.ts` (the relay) and
`pair-flow.ts` (the flow, in the background worker).

- **Where.** Pairing is started from the extension's popup, for the https site in the current
  tab, as Chrome reports it. The extension reaches the site and its relay only with the
  person's permission for each origin, asked the first time (`optional_host_permissions`). A
  development build also pairs on `http://localhost` and `127.0.0.1`; the shipped build
  refuses both, and a relay there.
- **Sign-in.** `GET {origin}/api/auth/keystone?pubkey=<key>` answers `{"challenge": …}`. The
  extension signs `sign_in_content(origin, challenge, iat)` as kind `signin` and posts
  `{challenge, signed}` to `pair/init`. It never signs a bare challenge, and a challenge that
  is not lowercase hex of 16 to 64 bytes is not signed at all.
- **No fallback.** A `404` from `pair/init` (or from the challenge) is shown as "This site does
  not support secure device pairing yet". No older flow is tried.
- **The answer** must be `200` with exactly a `pairing_id` (32 hex), a `claim_token` (64 hex)
  and a signed request. The request is verified with old-form signatures refused, and must be
  a pair request, for the tab's origin, for that `pairing_id`, not past `expires_at` by the
  extension's own clock.
- **Pins.** A different service key than the one pinned for the origin is blocked and the
  pairing cancelled. A different relay under the same key is shown, old and new, and nothing
  goes on until the person accepts that very relay. Key and relay are pinned when the pairing
  goes ahead, that is when the room is opened.
- **Secrets.** The one-time secret key, the `claim_token`, the desktop's room secret and the
  `pairing_id` live in the worker and in `chrome.storage.session` only. The popup is sent the
  QR code as a grid of modules, later the new key's fingerprint, and never any of them. They
  are removed when the pairing is confirmed, cancelled, refused or out of time; the one-time
  key and the room secrets already when the claim is handed in.
- **The QR code** is drawn at 300 px a side or more, error correction M, with a 4-module quiet
  zone.
- **The wait** on the relay is in the worker, so closing the popup ends nothing. The relay
  gives the desktop's place in a room once: if Chrome stops the worker during the wait, the
  pairing is ended and cancelled at S, and the person starts again. After the claim is handed
  in a restarted worker carries on from the stored state.
- **The frame** from the relay is the bare envelope. It is bounded (4096 bytes, exactly `v`,
  `e`, `iv`, `ct`), opened with the one-time key and checked with `verify_pair_claim` before
  anything is posted. One that fails ends the pairing: the room carries one answer.
- **Confirm.** The popup shows the new key's fingerprint and an input. The code is typed, never
  shown. The button takes no focus, works only after the view has been shown and focused for a
  full second, again after every refocus, and only for the person's own click or key. The
  confirmation is signed as kind `pair` by the key that signed in.
- **Refusals.** S answers a refused call with a status other than `200` and
  `{"error": <the refusal's name>}`. `wrong_code` lets the person type again; the third wrong
  code ends the pairing in the extension too. Anything else ends it. Cancel, and every ending
  that is not a success or a timeout, posts `pair/cancel` with the token.

## Rules that hold throughout

- **Single use.** Confirmed, cancelled, expired or failed three times: the pairing is deleted.
- **Check, then change.** A refused call changes nothing but the count of failures. A key is
  handed out only by a successful `confirm`.
- **Three failures.** Wrong tokens, wrong codes, bad confirmations and confirmations before any
  claim share one count; the third ends the pairing (`MAX_PAIR_FAILS`).
- **120 seconds, end to end.** Issue, claim and confirm all fall inside the request's lifetime.
- **The domain-separated form only.** No message of a pairing is taken in the old signature
  form.

## Why each piece is there

| Attack | What stops it |
|---|---|
| Someone photographs the QR code and posts a key to S. | They have no `claim_token`. Three tries end the pairing. |
| Someone photographs the QR code and sends a well-made claim through the relay before P does. | E hands it in and S holds it, but its code is not the one on P's screen, so the person's code is wrong. The attacker cannot confirm: no token, and not the init key. P's own claim arrives second and is a conflict. The pairing fails; no key is added. |
| The relay reads P's claim and builds a claim for its own key with the same 6-digit code (about a million tries). | The claim is sealed to `epk`. The relay sees ciphertext, so it has no code to aim at. |
| The relay changes, truncates or replays an envelope. | AES-GCM, with the `pairing_id` in the key derivation and in the associated data. |
| A claim from another pairing, another site or another request is replayed. | The claim names the origin, the pairing, the request's hash and its nonce, and all four are checked. |
| An approval, a sign-in or an old-form signature is offered as a claim or a confirmation. | The kind is in the signed bytes; a pair request cannot be approved at all. |
| The token leaks (a log, a proxy) but the init key does not. | The confirmation must be signed by the init key. |
| A second claim tries to replace the first. | `Issued → Pending` happens once. |
| A key that is already on an account is claimed. | Refused at claim, and again by the store when the key is added. |

What is left to the person: if someone can see P's screen, holds the QR code and controls the
relay, all in the same two minutes, they can aim a claim at the code they see. The fingerprint
E shows is then the last check: it is not the one on P's screen. So E shows the fingerprint
beside the code input, and P shows its own.

## Trust on first use

There is no signed record yet that says which key and which relay belong to an origin. So E and
P each pin the service key and the relay the first time they see them for an origin, and from
then on:

- a different service key is blocked;
- a different relay under the same key is shown as a warning that must be accepted on purpose.

The first use is trusted. The endpoint path is fixed, as written above. Both are to be replaced
by a signed service record that the origin publishes.

## Checklist for a service

A service passes when every line holds. `PairingSession` does the checks marked *core*; the
rest is the service's own work.

**Opening a pairing**

- [ ] `pair/init` needs a sign-in verified with `Legacy::Reject`, made just now.
- [ ] At most 5 inits per account and 20 per IP address in 10 minutes.
- [ ] `pairing_id` and `claim_token` come from 48 bytes of the operating system's random
      source, drawn for this pairing alone.
- [ ] One live pairing per account: a new init deletes the old one.
- [ ] The token is sent to E once, over TLS. It is not stored and not logged. *core* stores
      only its hash.
- [ ] The lifetime is at most 120 seconds. *core*

**Every call**

- [ ] Load the session, make the call, and store the session again (or delete it when
      `is_closed()`), as one atomic step, whether the call was accepted or refused. Two calls
      at once must not both act on the same stored state.
- [ ] Sessions past `expires_at` are swept away even if nobody calls.
- [ ] About 60 requests per IP address per minute across `pair/*`.
- [ ] Refusals say no more than the refusal's name. No claim, key or code is echoed to anyone
      but the caller that holds the token.

**Claim**

- [ ] The token is compared in constant time, by hash. *core*
- [ ] The claim is verified before the state changes. *core*
- [ ] `key_is_registered` looks the key up across **all** accounts, not only this one.
- [ ] A second claim gets 409 and replaces nothing. *core*
- [ ] Nothing is added to the account at claim. *core*

**Confirm**

- [ ] The code is compared in constant time. *core*
- [ ] The confirmation is signed by the init key, for this pairing and this claim. *core*
- [ ] Three failures end the pairing. *core*
- [ ] Deleting the session and adding the key are one transaction, and the store refuses a key
      that is already on any account.
- [ ] The account's other devices are told (`DeviceAdded`: account, fingerprint, time, origin).

**Not offered**

- [ ] No endpoint adds a device from a pairing id and a signature alone.
- [ ] No fallback to an older pairing flow: a fallback is a downgrade an attacker can ask for.

## For other languages

`test-vectors/pairing.json` is built by `test-vectors/tools/gen_pairing.py`, in Python, with
none of the Rust code. It pins: the issued request; 25 requests that must or must not verify;
claim content byte for byte; 77 claims for Ed25519 and P-256 phone keys, with their codes and
fingerprints; codes with leading zeros; confirmations; two sealed envelopes byte for byte; and
35 envelopes that must or must not open.

In JavaScript the same Rust runs as WebAssembly (`wasm/js/keystone-core.ts`): `pairContent`,
`verifyPairClaim`, `pairCode`, `pairConfirmContent`, `pairSeal`, `pairOpen` for the devices, and
`pairIssue`, `pairClaim`, `pairConfirm` for a service. WebAssembly has no random source here, so
each takes its random bytes from the caller.
