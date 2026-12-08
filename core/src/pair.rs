//! Pairing a new device with an account. The whole protocol is in `docs/PAIRING.md`.
//!
//! Four parties: the existing device **E** (signed in), the service **S**, the new device
//! **P**, and the relay **R**, which is not trusted.
//!
//! 1. E signs in and asks S to open a pairing. S answers with a `pairing_id`, a `claim_token`
//!    that never leaves E and S, and a pair request it signed (`PairingSession::issue`).
//! 2. E shows P a QR code: the signed request and a one-time X25519 key `epk`.
//! 3. P verifies the request and signs a claim naming its own key (`pair_content`, signed as
//!    `SignatureKind::Pair`). It seals the claim to `epk` (`seal_pair_claim`), sends it by the
//!    relay, and shows a 6-digit code (`pair_code`) and its own key's fingerprint.
//! 4. E opens the envelope (`open_pair_envelope`), checks the claim (`verify_pair_claim`), and
//!    hands it to S with the token (`PairingSession::claim`).
//! 5. The person reads the code off P and types it into E. E signs a confirmation
//!    (`pair_confirm_content`) and sends both with the token (`PairingSession::confirm`). Only
//!    then is the new key added.
//!
//! What each piece is for:
//!
//! - The **token** is never in the QR code, so a photo of the code is not enough to claim or
//!   confirm anything.
//! - The **claim is sealed** to a key only E holds, so the relay sees ciphertext. A relay that
//!   could read the claim could try claims of its own until one had the same code.
//! - The **code** comes from the hash of the whole claim: the new key, the origin, the request
//!   and a fresh nonce. E never shows it. A claim from any other device has another code.
//! - The **confirmation is signed** by the key that opened the pairing, so the token alone
//!   does not add a device.
//!
//! Nothing here draws randomness or reads a clock: the caller passes both in. Every random
//! value must be fresh from a cryptographic source and used once.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::error::KeystoneError;
use crate::identity::{Legacy, SignatureKind, SignedMessage};
use crate::key::{PublicKey, key_fingerprint};
use crate::request::{
    Purpose, ServiceRequest, VerifiedRequest, is_lower_hex, validate_origin, validate_pairing_id,
};

pub use crate::request::{MAX_PAIR_LIFETIME_SECS, PAIR_NONCE_BYTES, PAIRING_ID_BYTES};

pub const PAIR_KIND: &str = "keystone.pair";
pub const PAIR_CONFIRM_KIND: &str = "keystone.pair-confirm";
/// The first bytes of what a pair code hashes.
pub const PAIR_CODE_DOMAIN: &str = "keystone/v1/pair-code";
/// The first bytes of the HKDF `info` for a sealed claim.
pub const PAIR_ENVELOPE_INFO: &str = "keystone/v1/pair-envelope";
/// The first bytes of what the nonce of an issued pair request hashes.
pub const PAIR_NONCE_DOMAIN: &str = "keystone/v1/pair-nonce";
const VERSION: u32 = 1;

/// Bound on a claim's or a confirmation's content, checked before parsing.
pub const MAX_CLAIM_LEN: usize = 1024;
/// Bound on a sealed claim, checked before parsing.
pub const MAX_ENVELOPE_LEN: usize = 4096;
/// A claim's `ts` may be this long before the request was issued, for a slow phone clock.
pub const PAIR_TS_SKEW_SECS: u64 = 60;
/// A session is over after this many failed calls.
pub const MAX_PAIR_FAILS: u8 = 3;
/// The claim's own nonce: this many bytes.
pub const CLAIM_NONCE_BYTES: usize = 16;
/// The random bytes `PairingSession::issue` takes: the pairing id, then the claim token.
pub const PAIR_ISSUE_RANDOM_BYTES: usize = 48;
/// The random bytes `seal_pair_claim` takes: an X25519 secret, then the AES-GCM nonce.
pub const PAIR_SEAL_RANDOM_BYTES: usize = 44;
const CLAIM_TOKEN_BYTES: usize = 32;
const CODE_DIGITS: usize = 6;
const X25519_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MAX_ACCOUNT_LEN: usize = 256;
const HASH_HEX_LEN: usize = 64;

fn fail<T>(message: &str) -> Result<T, KeystoneError> {
    Err(KeystoneError::Pairing(message.into()))
}

fn is_hash_hex(s: &str) -> bool {
    s.len() == HASH_HEX_LEN && is_lower_hex(s)
}

// --- The claim ----------------------------------------------------------------------------

/// What the new device signs, as `SignatureKind::Pair`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimContent {
    kind: String,
    v: u32,
    origin: String,
    pairing_id: String,
    /// The pair request's nonce.
    challenge: String,
    /// The pair request's content hash.
    request: String,
    /// The new device's key, wire form. The claim is signed by this key.
    pubkey: String,
    /// 16 fresh random bytes, lowercase hex.
    nonce: String,
    /// Unix seconds on the new device's clock.
    ts: u64,
}

/// What a claim must say: the values of the pair request it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairExpected {
    pub origin: String,
    pub pairing_id: String,
    /// The pair request's nonce.
    pub challenge: String,
    /// The pair request's content hash.
    pub request_hash: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl PairExpected {
    /// From a verified request, which must be a pair request.
    pub fn from_request(verified: &VerifiedRequest) -> Result<Self, KeystoneError> {
        let request = &verified.request;
        let pairing_id = match (&request.purpose, &request.pairing_id) {
            (Purpose::Pair, Some(pairing_id)) => pairing_id.clone(),
            _ => return fail("not a pair request"),
        };
        Ok(Self {
            origin: request.origin.clone(),
            pairing_id,
            challenge: request.nonce.clone(),
            request_hash: verified.hash.clone(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
        })
    }

    fn validate(&self) -> Result<(), KeystoneError> {
        validate_origin(&self.origin).map_err(pairing)?;
        validate_pairing_id(&self.pairing_id).map_err(pairing)?;
        if self.challenge.len() != PAIR_NONCE_BYTES * 2 || !is_lower_hex(&self.challenge) {
            return fail("challenge must be 32 bytes of lowercase hex");
        }
        if !is_hash_hex(&self.request_hash) {
            return fail("request hash must be 64 lowercase hex characters");
        }
        if self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > MAX_PAIR_LIFETIME_SECS
        {
            return fail("a pairing lives at most 120 seconds");
        }
        Ok(())
    }

    /// `ts` is inside `[issued_at - 60, expires_at]`.
    fn ts_in_window(&self, ts: u64) -> bool {
        ts >= self.issued_at.saturating_sub(PAIR_TS_SKEW_SECS) && ts <= self.expires_at
    }
}

/// Any other error, said as a pairing error.
fn pairing(e: KeystoneError) -> KeystoneError {
    match e {
        KeystoneError::Request(m) => KeystoneError::Pairing(m),
        other => other,
    }
}

/// The text the new device signs, as `SignatureKind::Pair`, to claim the pairing `expected`
/// describes for `pubkey`, its own key.
///
/// `nonce` is 16 fresh random bytes. `ts` is the device's clock, Unix seconds; a clock too far
/// from the service's is refused here, as the service would refuse the claim.
pub fn pair_content(
    expected: &PairExpected,
    pubkey: &PublicKey,
    nonce: &[u8; CLAIM_NONCE_BYTES],
    ts: u64,
) -> Result<String, KeystoneError> {
    expected.validate()?;
    if !expected.ts_in_window(ts) {
        return fail("this device's clock is outside the pairing's lifetime");
    }
    let content = serde_json::to_string(&ClaimContent {
        kind: PAIR_KIND.into(),
        v: VERSION,
        origin: expected.origin.clone(),
        pairing_id: expected.pairing_id.clone(),
        challenge: expected.challenge.clone(),
        request: expected.request_hash.clone(),
        pubkey: pubkey.to_wire(),
        nonce: hex::encode(nonce),
        ts,
    })?;
    if content.len() > MAX_CLAIM_LEN {
        return fail("claim is too long");
    }
    Ok(content)
}

/// A claim that answers the expected pair request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPairClaim {
    /// The new device's key: the key that signed the claim.
    pub new_key: PublicKey,
    /// The claim's content hash. The code and the confirmation are made from it.
    pub claim_hash: String,
    /// `key_fingerprint(new_key)`: what the existing device shows.
    pub fingerprint: String,
}

/// Check a signed claim against the pair request it must answer, at `now`.
///
/// The existing device runs this on what it opened from the relay, and the service runs it
/// again inside `PairingSession::claim`. The signature must be in the domain-separated form, as
/// `SignatureKind::Pair`; the old form is never taken.
///
/// This does not know whether the key already belongs to an account: that is the service's
/// check, made in `PairingSession::claim`.
pub fn verify_pair_claim(
    claim: &SignedMessage,
    expected: &PairExpected,
    now: u64,
) -> Result<VerifiedPairClaim, KeystoneError> {
    expected.validate()?;
    if claim.content.len() > MAX_CLAIM_LEN {
        return fail("claim is too long");
    }
    claim.verify_as(SignatureKind::Pair, Legacy::Reject)?;
    let content: ClaimContent = serde_json::from_str(&claim.content)
        .map_err(|e| KeystoneError::Pairing(format!("not a pair claim: {e}")))?;
    if content.kind != PAIR_KIND {
        return fail("kind is not keystone.pair");
    }
    if content.v != VERSION {
        return fail("unsupported version");
    }
    // The claim names the key that signed it, in that key's one wire spelling.
    let new_key = PublicKey::from_wire(&claim.author)?;
    if content.pubkey != claim.author || content.pubkey != new_key.to_wire() {
        return fail("the claim is not signed by the key it names");
    }
    if content.origin != expected.origin {
        return fail("claim is for a different site");
    }
    if content.pairing_id != expected.pairing_id {
        return fail("claim is for a different pairing");
    }
    if content.challenge != expected.challenge {
        return fail("claim is for a different challenge");
    }
    if content.request != expected.request_hash {
        return fail("claim is for a different request");
    }
    if content.nonce.len() != CLAIM_NONCE_BYTES * 2 || !is_lower_hex(&content.nonce) {
        return fail("claim nonce must be 16 bytes of lowercase hex");
    }
    if !expected.ts_in_window(content.ts) {
        return fail("claim was made outside the pairing's lifetime");
    }
    if now > expected.expires_at {
        return fail("the pairing has expired");
    }
    Ok(VerifiedPairClaim {
        fingerprint: key_fingerprint(&new_key),
        new_key,
        claim_hash: claim.content_hash.clone(),
    })
}

/// The 6-digit code the new device shows and the person types into the existing device:
///
/// ```text
/// claim_hash = lowercase_hex(blake3(utf8(claim_content)))
/// d          = blake3("keystone/v1/pair-code" || 0x00 || ascii(claim_hash))
/// code       = u64_be(d[0..8]) mod 1_000_000, as 6 decimal digits with leading zeros
/// ```
///
/// `claim_hash` is the `content_hash` of the signed claim. The existing device never shows
/// the code: a person who types what the new device shows has compared the two.
pub fn pair_code(claim_hash: &str) -> Result<String, KeystoneError> {
    if !is_hash_hex(claim_hash) {
        return fail("claim hash must be 64 lowercase hex characters");
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAIR_CODE_DOMAIN.as_bytes());
    hasher.update(&[0]);
    hasher.update(claim_hash.as_bytes());
    let digest = hasher.finalize();
    let mut head = [0u8; 8];
    for (to, from) in head.iter_mut().zip(digest.as_bytes()) {
        *to = *from;
    }
    Ok(format!(
        "{:0width$}",
        u64::from_be_bytes(head) % 1_000_000,
        width = CODE_DIGITS
    ))
}

// --- The confirmation ---------------------------------------------------------------------

/// What the existing device signs, as `SignatureKind::Pair`, to confirm a claim. Its `kind`
/// is not a claim's, and neither parses as the other.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmContent {
    kind: String,
    v: u32,
    pairing_id: String,
    /// The confirmed claim's content hash.
    claim: String,
}

/// The text the existing device signs, as `SignatureKind::Pair`, with the key it opened the
/// pairing with, to confirm the claim whose content hash is `claim_hash`.
pub fn pair_confirm_content(pairing_id: &str, claim_hash: &str) -> Result<String, KeystoneError> {
    validate_pairing_id(pairing_id).map_err(pairing)?;
    if !is_hash_hex(claim_hash) {
        return fail("claim hash must be 64 lowercase hex characters");
    }
    Ok(serde_json::to_string(&ConfirmContent {
        kind: PAIR_CONFIRM_KIND.into(),
        v: VERSION,
        pairing_id: pairing_id.into(),
        claim: claim_hash.into(),
    })?)
}

/// Check a signed confirmation: signed as `SignatureKind::Pair` in the domain-separated form,
/// by `init_key` (the key that opened the pairing), for this pairing and this claim.
pub fn verify_pair_confirm(
    confirm: &SignedMessage,
    init_key: &PublicKey,
    pairing_id: &str,
    claim_hash: &str,
) -> Result<(), KeystoneError> {
    if confirm.content.len() > MAX_CLAIM_LEN {
        return fail("confirmation is too long");
    }
    confirm.verify_as(SignatureKind::Pair, Legacy::Reject)?;
    if PublicKey::from_wire(&confirm.author)? != *init_key {
        return fail("confirmation is not signed by the key that opened the pairing");
    }
    let content: ConfirmContent = serde_json::from_str(&confirm.content)
        .map_err(|e| KeystoneError::Pairing(format!("not a pair confirmation: {e}")))?;
    if content.kind != PAIR_CONFIRM_KIND {
        return fail("kind is not keystone.pair-confirm");
    }
    if content.v != VERSION {
        return fail("unsupported version");
    }
    if content.pairing_id != pairing_id {
        return fail("confirmation is for a different pairing");
    }
    if content.claim != claim_hash {
        return fail("confirmation is for a different claim");
    }
    Ok(())
}

// --- The sealed claim ---------------------------------------------------------------------

/// A claim on its way through the relay, readable only by the existing device.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    v: u32,
    /// The sender's one-time X25519 public key, 32 bytes of lowercase hex.
    e: String,
    /// The AES-GCM nonce, 12 bytes of lowercase hex.
    iv: String,
    /// The ciphertext and its tag, lowercase hex.
    ct: String,
}

/// What is sealed: the signed claim, and nothing else.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedClaim {
    author: String,
    content: String,
    content_hash: String,
    signature: String,
}

/// `len` bytes from exactly `2 * len` lowercase hex characters.
fn fixed_hex<const N: usize>(s: &str, what: &str) -> Result<[u8; N], KeystoneError> {
    let bad = || KeystoneError::Pairing(format!("{what} must be {N} bytes of lowercase hex"));
    if s.len() != N * 2 || !is_lower_hex(s) {
        return Err(bad());
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).map_err(|_| bad())?;
    Ok(out)
}

/// The AES-256-GCM key for one envelope:
///
/// ```text
/// HKDF-SHA256(ikm = X25519(secret, their_public), salt = utf8(pairing_id),
///             info = "keystone/v1/pair-envelope" || e || epk, L = 32)
/// ```
///
/// with `e` and `epk` as their 32 raw bytes each.
fn envelope_cipher(
    secret: &StaticSecret,
    their_public: &X25519PublicKey,
    e: &[u8; X25519_BYTES],
    epk: &[u8; X25519_BYTES],
    pairing_id: &str,
) -> Result<Aes256Gcm, KeystoneError> {
    let shared = secret.diffie_hellman(their_public);
    // A low-order public key gives the same shared secret to everyone.
    if !shared.was_contributory() {
        return fail("not a usable X25519 public key");
    }
    let mut info = Vec::with_capacity(PAIR_ENVELOPE_INFO.len() + 2 * X25519_BYTES);
    info.extend_from_slice(PAIR_ENVELOPE_INFO.as_bytes());
    info.extend_from_slice(e);
    info.extend_from_slice(epk);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(pairing_id.as_bytes()), shared.as_bytes())
        .expand(&info, &mut key)
        .map_err(|_| KeystoneError::Pairing("key derivation failed".into()))?;
    Ok(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key)))
}

/// Seal a signed claim to `epk`, the one-time X25519 key from the QR code (32 bytes of
/// lowercase hex), for the pairing `pairing_id`. Returns the envelope to send on the relay:
///
/// ```text
/// {"v":1,"e":<one-time public key, hex>,"iv":<12 bytes, hex>,"ct":<ciphertext and tag, hex>}
/// ```
///
/// AES-256-GCM over the claim as JSON, with `utf8(pairing_id)` as associated data.
///
/// `random` is 44 fresh random bytes: a one-time X25519 secret (32), then the nonce (12).
/// Never use the same bytes twice.
pub fn seal_pair_claim(
    claim: &SignedMessage,
    epk: &str,
    pairing_id: &str,
    random: &[u8; PAIR_SEAL_RANDOM_BYTES],
) -> Result<String, KeystoneError> {
    validate_pairing_id(pairing_id).map_err(pairing)?;
    if claim.content.len() > MAX_CLAIM_LEN {
        return fail("claim is too long");
    }
    let epk_bytes: [u8; X25519_BYTES] = fixed_hex(epk, "epk")?;
    let halves = random
        .split_first_chunk::<X25519_BYTES>()
        .and_then(|(secret, iv)| Some((*secret, <[u8; IV_BYTES]>::try_from(iv).ok()?)));
    let Some((secret_bytes, iv)) = halves else {
        return fail("random must be 44 bytes");
    };

    let secret = StaticSecret::from(secret_bytes);
    let e = X25519PublicKey::from(&secret).to_bytes();
    let cipher = envelope_cipher(
        &secret,
        &X25519PublicKey::from(epk_bytes),
        &e,
        &epk_bytes,
        pairing_id,
    )?;
    let plaintext = serde_json::to_vec(&SealedClaim {
        author: claim.author.clone(),
        content: claim.content.clone(),
        content_hash: claim.content_hash.clone(),
        signature: claim.signature.clone(),
    })?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &plaintext,
                aad: pairing_id.as_bytes(),
            },
        )
        .map_err(|_| KeystoneError::Pairing("sealing failed".into()))?;
    let envelope = serde_json::to_string(&Envelope {
        v: VERSION,
        e: hex::encode(e),
        iv: hex::encode(iv),
        ct: hex::encode(ct),
    })?;
    if envelope.len() > MAX_ENVELOPE_LEN {
        return fail("envelope is too long");
    }
    Ok(envelope)
}

/// Open an envelope from the relay with `esk`, the X25519 secret whose public key went into
/// the QR code, for the pairing `pairing_id`. Anything not sealed to that key for that
/// pairing is refused, and so is anything too long, changed or cut short.
///
/// The claim that comes out is not yet checked: run `verify_pair_claim` on it.
pub fn open_pair_envelope(
    envelope: &str,
    esk: &[u8; X25519_BYTES],
    pairing_id: &str,
) -> Result<SignedMessage, KeystoneError> {
    validate_pairing_id(pairing_id).map_err(pairing)?;
    if envelope.len() > MAX_ENVELOPE_LEN {
        return fail("envelope is too long");
    }
    let envelope: Envelope = serde_json::from_str(envelope)
        .map_err(|e| KeystoneError::Pairing(format!("not a pair envelope: {e}")))?;
    if envelope.v != VERSION {
        return fail("unsupported version");
    }
    let e: [u8; X25519_BYTES] = fixed_hex(&envelope.e, "e")?;
    let iv: [u8; IV_BYTES] = fixed_hex(&envelope.iv, "iv")?;
    if envelope.ct.len() <= TAG_BYTES * 2
        || !envelope.ct.len().is_multiple_of(2)
        || !is_lower_hex(&envelope.ct)
    {
        return fail("ct must be lowercase hex, longer than its tag");
    }
    let ct = hex::decode(&envelope.ct)?;

    let secret = StaticSecret::from(*esk);
    let epk = X25519PublicKey::from(&secret).to_bytes();
    let cipher = envelope_cipher(&secret, &X25519PublicKey::from(e), &e, &epk, pairing_id)?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: &ct,
                aad: pairing_id.as_bytes(),
            },
        )
        .map_err(|_| KeystoneError::Pairing("envelope was not sealed for this pairing".into()))?;
    let claim: SealedClaim = serde_json::from_slice(&plaintext)
        .map_err(|e| KeystoneError::Pairing(format!("not a sealed claim: {e}")))?;
    if claim.content.len() > MAX_CLAIM_LEN {
        return fail("claim is too long");
    }
    Ok(SignedMessage {
        author: claim.author,
        content: claim.content,
        content_hash: claim.content_hash,
        signature: claim.signature,
    })
}

// --- The service's side -------------------------------------------------------------------

/// Why a session refused a call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PairRefusal {
    /// The session is over. Delete it.
    #[error("the pairing is over")]
    Closed,
    /// The claim token is missing or wrong. Counted.
    #[error("wrong claim token")]
    BadToken,
    /// Past `expires_at`. The session is over.
    #[error("the pairing has expired")]
    Expired,
    /// A claim was already accepted. The first one stands. Answer 409.
    #[error("the pairing has already been claimed")]
    Conflict,
    /// The claim does not answer this pairing's request.
    #[error("claim refused: {0}")]
    BadClaim(String),
    /// The claimed key already belongs to an account.
    #[error("that key already belongs to an account")]
    KeyRegistered,
    /// A confirmation before any claim. Counted.
    #[error("nothing has been claimed yet")]
    NotClaimed,
    /// The code is not the claim's. Counted.
    #[error("wrong code")]
    WrongCode,
    /// The confirmation is not signed, for this claim, by the key that opened the pairing.
    /// Counted.
    #[error("confirmation refused: {0}")]
    BadConfirm(String),
}

impl PairRefusal {
    /// A fixed name for each refusal, for an API answer.
    pub fn as_str(&self) -> &'static str {
        match self {
            PairRefusal::Closed => "closed",
            PairRefusal::BadToken => "bad_token",
            PairRefusal::Expired => "expired",
            PairRefusal::Conflict => "conflict",
            PairRefusal::BadClaim(_) => "bad_claim",
            PairRefusal::KeyRegistered => "key_registered",
            PairRefusal::NotClaimed => "not_claimed",
            PairRefusal::WrongCode => "wrong_code",
            PairRefusal::BadConfirm(_) => "bad_confirm",
        }
    }
}

impl From<PairRefusal> for KeystoneError {
    fn from(refusal: PairRefusal) -> Self {
        KeystoneError::Pairing(refusal.to_string())
    }
}

/// Where a session stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum PairState {
    /// Waiting for a claim.
    Issued,
    /// A claim is accepted and waits for the code. The key is not added yet.
    Pending {
        /// The claimed key, wire form.
        new_key: String,
        claim_hash: String,
    },
    /// Over: confirmed, cancelled, expired, or failed too often. Delete it.
    Closed,
}

/// What a service is asked to open a pairing for.
#[derive(Debug, Clone)]
pub struct PairIssue<'a> {
    /// The service's name, as in any request: a label.
    pub service: &'a str,
    /// The service's own origin.
    pub origin: &'a str,
    /// The relay the new device answers on.
    pub relay: &'a str,
    /// The account the device will be added to: the service's own identifier, 1 to 256 bytes.
    pub account: &'a str,
    /// The key that just signed in to this account, and that must sign the confirmation.
    pub init_key: &'a PublicKey,
    /// How long the pairing lives, at most `MAX_PAIR_LIFETIME_SECS`.
    pub lifetime_secs: u64,
}

/// A pairing just opened.
#[derive(Clone)]
pub struct IssuedPairing {
    /// Store this, keyed by `pairing_id`. It holds the token's hash, never the token.
    pub session: PairingSession,
    pub pairing_id: String,
    /// 32 bytes of lowercase hex, for the existing device only. Never in the QR code, never
    /// stored, never logged.
    pub claim_token: String,
    /// Sign this with the service's key (`ServiceRequest::sign`) and send it with the two
    /// values above.
    pub request: ServiceRequest,
}

impl std::fmt::Debug for IssuedPairing {
    // The token is left out, so it cannot reach a log by way of `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedPairing")
            .field("pairing_id", &self.pairing_id)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

/// A device was added. The service must tell the account's other devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAdded {
    pub account: String,
    /// `key_fingerprint` of the new key.
    pub fingerprint: String,
    /// Unix seconds.
    pub at: u64,
    pub origin: String,
}

/// A confirmed pairing: add `new_key` to the account, in the same transaction that deletes
/// the session, and send `event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairConfirmed {
    pub new_key: PublicKey,
    pub event: DeviceAdded,
}

/// One pairing, as the service holds it: a state machine with no clock, no randomness and no
/// storage of its own. It serializes with serde, so it can live in any store.
///
/// ```text
/// issue ──> Issued ──claim──> Pending ──confirm──> Closed (the key is added)
///              │                 │
///              └─────────────────┴── cancel, expiry, or 3 failed calls ──> Closed
/// ```
///
/// **After every call, store the session again, or delete it if `is_closed()`**, and do so
/// whether the call succeeded or not: a refusal may have counted a failure or ended the
/// session. Load, call and store must be one atomic step, so that two calls at once cannot
/// both act on the same state.
///
/// A refused call changes nothing but the failure count, or ends the session. A key is only
/// ever handed out by a successful `confirm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingSession {
    pairing_id: String,
    /// Lowercase hex of blake3 over the token's 32 bytes.
    token_hash: String,
    account: String,
    /// The key that opened the pairing, wire form.
    init_key: String,
    origin: String,
    /// The issued request's nonce.
    challenge: String,
    /// The issued request's content hash.
    request_hash: String,
    issued_at: u64,
    expires_at: u64,
    fails: u8,
    state: PairState,
}

impl PairingSession {
    /// Open a pairing for an account whose device has just signed in with `init_key`.
    ///
    /// `random` is 48 fresh bytes from a cryptographic source: the pairing id (16), then the
    /// claim token (32). The request's nonce is
    /// `blake3("keystone/v1/pair-nonce" || 0x00 || random)`, so it is fresh when they are and
    /// says nothing about the token.
    ///
    /// The service keeps one live session per account: delete any older one before storing
    /// this one.
    pub fn issue(
        issue: &PairIssue<'_>,
        random: &[u8; PAIR_ISSUE_RANDOM_BYTES],
        now: u64,
    ) -> Result<IssuedPairing, KeystoneError> {
        if issue.lifetime_secs == 0 || issue.lifetime_secs > MAX_PAIR_LIFETIME_SECS {
            return fail("a pairing lives 1 to 120 seconds");
        }
        if issue.account.is_empty() || issue.account.len() > MAX_ACCOUNT_LEN {
            return fail("account must be 1 to 256 bytes");
        }
        let (id_bytes, token_bytes) = random.split_at(PAIRING_ID_BYTES);
        let pairing_id = hex::encode(id_bytes);
        let mut hasher = blake3::Hasher::new();
        hasher.update(PAIR_NONCE_DOMAIN.as_bytes());
        hasher.update(&[0]);
        hasher.update(random);
        let nonce = *hasher.finalize().as_bytes();

        let request = ServiceRequest::new_pair(
            issue.service,
            issue.origin,
            issue.relay,
            &pairing_id,
            &nonce,
            now,
            issue.lifetime_secs,
        )
        .map_err(pairing)?;
        let content = serde_json::to_string(&request)?;
        let session = PairingSession {
            pairing_id: pairing_id.clone(),
            token_hash: blake3::hash(token_bytes).to_hex().to_string(),
            account: issue.account.into(),
            init_key: issue.init_key.to_wire(),
            origin: request.origin.clone(),
            challenge: request.nonce.clone(),
            request_hash: blake3::hash(content.as_bytes()).to_hex().to_string(),
            issued_at: request.issued_at,
            expires_at: request.expires_at,
            fails: 0,
            state: PairState::Issued,
        };
        Ok(IssuedPairing {
            session,
            pairing_id,
            claim_token: hex::encode(token_bytes),
            request,
        })
    }

    pub fn pairing_id(&self) -> &str {
        &self.pairing_id
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    pub fn state(&self) -> &PairState {
        &self.state
    }

    /// Failed calls so far.
    pub fn fails(&self) -> u8 {
        self.fails
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The session is over and must be deleted.
    pub fn is_closed(&self) -> bool {
        self.state == PairState::Closed
    }

    /// What a claim for this pairing must say.
    pub fn expected(&self) -> PairExpected {
        PairExpected {
            origin: self.origin.clone(),
            pairing_id: self.pairing_id.clone(),
            challenge: self.challenge.clone(),
            request_hash: self.request_hash.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    /// Count one failed call. The third ends the session.
    fn strike(&mut self, refusal: PairRefusal) -> PairRefusal {
        self.fails = self.fails.saturating_add(1);
        if self.fails >= MAX_PAIR_FAILS {
            self.state = PairState::Closed;
        }
        refusal
    }

    /// What every call starts with: the session is live, the token is right, and it has not
    /// expired. The token is compared in constant time, by its hash.
    fn admit(&mut self, claim_token: &str, now: u64) -> Result<(), PairRefusal> {
        if self.is_closed() {
            return Err(PairRefusal::Closed);
        }
        let stored: Option<[u8; 32]> = fixed_hex(&self.token_hash, "token hash").ok();
        let offered: Option<[u8; CLAIM_TOKEN_BYTES]> = fixed_hex(claim_token, "token").ok();
        let token_ok = match (stored, offered) {
            (Some(stored), Some(offered)) => {
                bool::from(blake3::hash(&offered).as_bytes().ct_eq(&stored))
            }
            _ => false,
        };
        if !token_ok {
            return Err(self.strike(PairRefusal::BadToken));
        }
        if now > self.expires_at {
            self.state = PairState::Closed;
            return Err(PairRefusal::Expired);
        }
        Ok(())
    }

    /// The existing device hands in the claim it opened from the relay.
    ///
    /// In order: the token; the expiry; that nothing is claimed yet; the claim itself
    /// (`verify_pair_claim`); and `key_is_registered`, the service's own lookup, which must
    /// say whether the key already belongs to **any** account. Only when all pass does the
    /// session move to `Pending`. A second claim is `Conflict` and changes nothing.
    ///
    /// Nothing is added to the account here. Show nothing of the claim to anyone but the
    /// caller.
    pub fn claim(
        &mut self,
        claim_token: &str,
        claim: &SignedMessage,
        now: u64,
        key_is_registered: impl FnOnce(&PublicKey) -> bool,
    ) -> Result<VerifiedPairClaim, PairRefusal> {
        self.admit(claim_token, now)?;
        if self.state != PairState::Issued {
            return Err(PairRefusal::Conflict);
        }
        let verified = verify_pair_claim(claim, &self.expected(), now)
            .map_err(|e| PairRefusal::BadClaim(e.to_string()))?;
        if key_is_registered(&verified.new_key) {
            return Err(PairRefusal::KeyRegistered);
        }
        self.state = PairState::Pending {
            new_key: verified.new_key.to_wire(),
            claim_hash: verified.claim_hash.clone(),
        };
        Ok(verified)
    }

    /// The existing device confirms: the token, the code the person read off the new device,
    /// and `confirm`, the confirmation signed by the key that opened the pairing.
    ///
    /// Every failure here is counted, and the third ends the session. On success the session
    /// is closed: in one transaction, delete it and add `new_key` to `account()`; then send
    /// the event to the account's other devices. `new_key` must still belong to no account
    /// when it is added: let the store enforce that.
    pub fn confirm(
        &mut self,
        claim_token: &str,
        code: &str,
        confirm: &SignedMessage,
        now: u64,
    ) -> Result<PairConfirmed, PairRefusal> {
        self.admit(claim_token, now)?;
        let (new_key, claim_hash) = match &self.state {
            PairState::Pending {
                new_key,
                claim_hash,
            } => (new_key.clone(), claim_hash.clone()),
            _ => return Err(self.strike(PairRefusal::NotClaimed)),
        };
        let code_ok = match pair_code(&claim_hash) {
            Ok(expected) => bool::from(expected.as_bytes().ct_eq(code.as_bytes())),
            Err(_) => false,
        };
        if !code_ok {
            return Err(self.strike(PairRefusal::WrongCode));
        }
        let checked = PublicKey::from_wire(&self.init_key)
            .and_then(|key| verify_pair_confirm(confirm, &key, &self.pairing_id, &claim_hash))
            .and_then(|()| PublicKey::from_wire(&new_key));
        let new_key = match checked {
            Ok(key) => key,
            Err(e) => return Err(self.strike(PairRefusal::BadConfirm(e.to_string()))),
        };
        self.state = PairState::Closed;
        Ok(PairConfirmed {
            event: DeviceAdded {
                account: self.account.clone(),
                fingerprint: key_fingerprint(&new_key),
                at: now,
                origin: self.origin.clone(),
            },
            new_key,
        })
    }

    /// The existing device gives up. With the right token the session is over; a wrong one is
    /// counted like any other.
    pub fn cancel(&mut self, claim_token: &str, now: u64) -> Result<(), PairRefusal> {
        match self.admit(claim_token, now) {
            // Expired is as over as cancelled.
            Ok(()) | Err(PairRefusal::Expired) => {
                self.state = PairState::Closed;
                Ok(())
            }
            Err(other) => Err(other),
        }
    }
}
