//! Pairing under attack, through the public API only.
//!
//! A small front desk is built here the way `docs/PAIRING.md` tells a service to build one:
//! it keeps `PairingSession`s in a map, stores or deletes one after every call, and adds a key
//! only when `confirm` succeeds. Then each test plays one attacker against it:
//!
//! 1. the flow as it should go, for both kinds of phone key;
//! 2. someone who photographed the QR code and claims first;
//! 3. someone who photographed the QR code and has no token;
//! 4. the request the old device route took: a pairing id and a bare signature;
//! 5. what a relay can push at the existing device;
//! 6. a relay that reads, keeps and changes everything it carries;
//! 7. replays of every message;
//! 8. late and long-lived pairings;
//! 9. wrong codes;
//! 10. messages signed as the wrong kind, or by the wrong key.
//!
//! In every one, the attacker's key must never reach the account.

// `old_form` signs with the deprecated signer on purpose: to show the result is refused.
#![allow(deprecated)]

use std::collections::HashMap;

use keystone_core::pair::{MAX_PAIR_FAILS, MAX_PAIR_LIFETIME_SECS};
use keystone_core::{
    DeviceAdded, Identity, KeystoneError, Legacy, PairExpected, PairIssue, PairRefusal, PairState,
    PairingSession, PublicKey, Purpose, ServiceRequest, SignatureKind, SignedMessage,
    VerifiedPairClaim, key_fingerprint, open_pair_envelope, pair_code, pair_confirm_content,
    pair_content, seal_pair_claim, signing_preimage, verify_approval, verify_pair_claim,
    verify_pair_confirm,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::{Value, json};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const NOW: u64 = 1_800_000_000;
const ORIGIN: &str = "https://desk.example.com";
const RELAY: &str = "wss://relay.example.com";
const ACCOUNT: &str = "account-0001";

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

// --- The front desk -----------------------------------------------------------------------

/// What the desk answers, as an HTTP status would say it.
#[derive(Debug, PartialEq)]
enum Answer<T> {
    Ok(T),
    /// 400: the body is not one this endpoint takes.
    BadBody,
    /// 404: no such pairing (never opened, or over and deleted).
    NoSuchPairing,
    Refused(PairRefusal),
}

impl<T: std::fmt::Debug> Answer<T> {
    fn ok(self) -> T {
        match self {
            Answer::Ok(value) => value,
            other => panic!("expected success, got {other:?}"),
        }
    }

    fn refusal(self) -> PairRefusal {
        match self {
            Answer::Refused(refusal) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimBody {
    pairing_id: String,
    claim_token: String,
    claim: SignedMessage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    pairing_id: String,
    claim_token: String,
    code: String,
    confirm_sig: SignedMessage,
}

struct Desk {
    identity: Identity,
    sessions: HashMap<String, PairingSession>,
    /// Every key the desk knows, wire form, and the account it belongs to.
    keys: HashMap<String, String>,
    events: Vec<DeviceAdded>,
}

/// What `/pair/init` answers.
#[derive(Clone)]
struct Init {
    pairing_id: String,
    claim_token: String,
    request: SignedMessage,
}

impl Desk {
    fn new() -> Self {
        Self {
            identity: Identity::generate(),
            sessions: HashMap::new(),
            keys: HashMap::new(),
            events: Vec::new(),
        }
    }

    /// `/pair/init`, after the device signed in with `init_key`.
    fn init_for(&mut self, init_key: &PublicKey, now: u64, lifetime_secs: u64) -> Init {
        let issued = PairingSession::issue(
            &PairIssue {
                service: "Front desk",
                origin: ORIGIN,
                relay: RELAY,
                account: ACCOUNT,
                init_key,
                lifetime_secs,
            },
            &random(),
            now,
        )
        .unwrap();
        // One live session per account.
        self.sessions.retain(|_, s| s.account() != ACCOUNT);
        self.sessions
            .insert(issued.pairing_id.clone(), issued.session);
        Init {
            pairing_id: issued.pairing_id,
            claim_token: issued.claim_token,
            request: issued.request.sign(&self.identity).unwrap(),
        }
    }

    /// Load, call, then store or delete: whatever the call answered.
    fn with_session<T>(
        &mut self,
        pairing_id: &str,
        call: impl FnOnce(&mut PairingSession, &HashMap<String, String>) -> Result<T, PairRefusal>,
    ) -> Answer<T> {
        let Some(mut session) = self.sessions.remove(pairing_id) else {
            return Answer::NoSuchPairing;
        };
        let result = call(&mut session, &self.keys);
        if !session.is_closed() {
            self.sessions.insert(pairing_id.into(), session);
        }
        match result {
            Ok(value) => Answer::Ok(value),
            Err(refusal) => Answer::Refused(refusal),
        }
    }

    /// `/pair/claim`.
    fn claim(&mut self, body: &Value, now: u64) -> Answer<VerifiedPairClaim> {
        let Ok(body) = serde_json::from_value::<ClaimBody>(body.clone()) else {
            return Answer::BadBody;
        };
        self.with_session(&body.pairing_id, |session, keys| {
            session.claim(&body.claim_token, &body.claim, now, |key| {
                keys.contains_key(&key.to_wire())
            })
        })
    }

    /// `/pair/confirm`.
    fn confirm(&mut self, body: &Value, now: u64) -> Answer<DeviceAdded> {
        let Ok(body) = serde_json::from_value::<ConfirmBody>(body.clone()) else {
            return Answer::BadBody;
        };
        let answer = self.with_session(&body.pairing_id, |session, _| {
            session.confirm(&body.claim_token, &body.code, &body.confirm_sig, now)
        });
        match answer {
            Answer::Ok(confirmed) => {
                self.keys
                    .insert(confirmed.new_key.to_wire(), confirmed.event.account.clone());
                self.events.push(confirmed.event.clone());
                Answer::Ok(confirmed.event)
            }
            Answer::BadBody => Answer::BadBody,
            Answer::NoSuchPairing => Answer::NoSuchPairing,
            Answer::Refused(refusal) => Answer::Refused(refusal),
        }
    }

    /// `/pair/cancel`.
    fn cancel(&mut self, pairing_id: &str, claim_token: &str, now: u64) -> Answer<()> {
        self.with_session(pairing_id, |session, _| session.cancel(claim_token, now))
    }

    fn session(&self, pairing_id: &str) -> Option<&PairingSession> {
        self.sessions.get(pairing_id)
    }
}

// --- The new device -----------------------------------------------------------------------

enum Phone {
    Ed25519(Identity),
    P256(SigningKey),
}

impl Phone {
    fn both() -> [Phone; 2] {
        [Phone::ed25519(), Phone::p256()]
    }

    fn ed25519() -> Phone {
        Phone::Ed25519(Identity::generate())
    }

    fn p256() -> Phone {
        Phone::P256(SigningKey::random(&mut OsRng))
    }

    fn key(&self) -> PublicKey {
        match self {
            Phone::Ed25519(id) => id.public_key(),
            Phone::P256(sk) => PublicKey::P256(*sk.verifying_key()),
        }
    }

    fn sign_as(&self, kind: SignatureKind, content: &str) -> SignedMessage {
        match self {
            Phone::Ed25519(id) => id.sign_as(kind, content),
            Phone::P256(sk) => {
                let signature: Signature = sk.sign(&signing_preimage(kind, content));
                let signature = signature.normalize_s().unwrap_or(signature);
                SignedMessage {
                    author: self.key().to_wire(),
                    content: content.into(),
                    content_hash: blake3::hash(content.as_bytes()).to_hex().to_string(),
                    signature: hex::encode(signature.to_bytes()),
                }
            }
        }
    }

    /// Scan the QR code, check the request, and sign a claim for this phone's own key.
    fn claim(&self, qr: &Qr, now: u64) -> SignedMessage {
        let verified = ServiceRequest::verify(&qr.request, now, Legacy::Reject).unwrap();
        assert_eq!(verified.request.purpose, Purpose::Pair);
        let expected = PairExpected::from_request(&verified).unwrap();
        let content = pair_content(&expected, &self.key(), &random(), now).unwrap();
        self.sign_as(SignatureKind::Pair, &content)
    }

    /// The claim, sealed for the relay, and the code this phone shows.
    fn answer(&self, qr: &Qr, now: u64) -> (String, String) {
        let claim = self.claim(qr, now);
        let pairing_id = qr.pairing_id();
        let envelope = seal_pair_claim(&claim, &qr.epk, &pairing_id, &random()).unwrap();
        (envelope, pair_code(&claim.content_hash).unwrap())
    }
}

// --- The existing device ------------------------------------------------------------------

/// What the QR code carries: the signed request and the one-time key. Nothing else.
#[derive(Clone)]
struct Qr {
    request: SignedMessage,
    epk: String,
}

impl Qr {
    fn pairing_id(&self) -> String {
        let request: ServiceRequest = serde_json::from_str(&self.request.content).unwrap();
        request.pairing_id.unwrap()
    }
}

struct Existing {
    identity: Identity,
    esk: [u8; 32],
    init: Init,
}

impl Existing {
    fn start(desk: &mut Desk, now: u64) -> Self {
        let identity = Identity::generate();
        let init = desk.init_for(&identity.public_key(), now, MAX_PAIR_LIFETIME_SECS);
        Self {
            identity,
            esk: random(),
            init,
        }
    }

    fn qr(&self) -> Qr {
        let epk = X25519PublicKey::from(&StaticSecret::from(self.esk));
        Qr {
            request: self.init.request.clone(),
            epk: hex::encode(epk.as_bytes()),
        }
    }

    fn expected(&self, now: u64) -> PairExpected {
        let verified = ServiceRequest::verify(&self.init.request, now, Legacy::Reject).unwrap();
        PairExpected::from_request(&verified).unwrap()
    }

    /// Open what came from the relay and check it. `None`: dropped, nothing reaches the desk.
    fn open(&self, envelope: &str, now: u64) -> Option<SignedMessage> {
        let claim = open_pair_envelope(envelope, &self.esk, &self.init.pairing_id).ok()?;
        verify_pair_claim(&claim, &self.expected(now), now).ok()?;
        Some(claim)
    }

    fn claim_body(&self, claim: &SignedMessage) -> Value {
        json!({
            "pairing_id": self.init.pairing_id,
            "claim_token": self.init.claim_token,
            "claim": claim,
        })
    }

    /// The body of a confirm, with the code the person typed.
    fn confirm_body(&self, claim_hash: &str, code: &str) -> Value {
        let content = pair_confirm_content(&self.init.pairing_id, claim_hash).unwrap();
        json!({
            "pairing_id": self.init.pairing_id,
            "claim_token": self.init.claim_token,
            "code": code,
            "confirm_sig": self.identity.sign_as(SignatureKind::Pair, &content),
        })
    }
}

/// A desk, an existing device with an open pairing, and its QR code.
fn opened() -> (Desk, Existing, Qr) {
    let mut desk = Desk::new();
    let existing = Existing::start(&mut desk, NOW);
    let qr = existing.qr();
    (desk, existing, qr)
}

/// Take a pairing as far as `Pending` for `phone`. Returns the claim and the phone's code.
fn pending(desk: &mut Desk, existing: &Existing, phone: &Phone) -> (SignedMessage, String) {
    let (envelope, code) = phone.answer(&existing.qr(), NOW + 5);
    let claim = existing.open(&envelope, NOW + 6).unwrap();
    desk.claim(&existing.claim_body(&claim), NOW + 6).ok();
    (claim, code)
}

fn assert_no_key_added(desk: &Desk) {
    assert!(desk.keys.is_empty(), "a key reached the account");
    assert!(desk.events.is_empty());
}

// --- 1. The flow as it should go ----------------------------------------------------------

#[test]
fn legit_flow() {
    for phone in Phone::both() {
        let (mut desk, existing, qr) = opened();
        assert_eq!(
            desk.session(&existing.init.pairing_id).unwrap().state(),
            &PairState::Issued
        );

        // The phone scans, signs, seals, sends, and shows its code and fingerprint.
        let (envelope, code_on_phone) = phone.answer(&qr, NOW + 5);
        let fingerprint_on_phone = key_fingerprint(&phone.key());

        // The existing device opens and checks the claim, then hands it to the desk.
        let claim = existing.open(&envelope, NOW + 6).unwrap();
        let claimed = desk.claim(&existing.claim_body(&claim), NOW + 6).ok();
        assert_eq!(claimed.new_key, phone.key());
        // What the existing device shows is what the phone shows.
        assert_eq!(claimed.fingerprint, fingerprint_on_phone);
        // Claimed is not added.
        assert_no_key_added(&desk);
        assert!(matches!(
            desk.session(&existing.init.pairing_id).unwrap().state(),
            PairState::Pending { .. }
        ));

        // The person types the phone's code into the existing device.
        let event = desk
            .confirm(
                &existing.confirm_body(&claimed.claim_hash, &code_on_phone),
                NOW + 20,
            )
            .ok();
        assert_eq!(
            event,
            DeviceAdded {
                account: ACCOUNT.into(),
                fingerprint: fingerprint_on_phone,
                at: NOW + 20,
                origin: ORIGIN.into(),
            }
        );
        assert_eq!(
            desk.keys.get(&phone.key().to_wire()).map(String::as_str),
            Some(ACCOUNT)
        );
        assert_eq!(desk.keys.len(), 1);
        // Single use: the session is gone.
        assert!(desk.session(&existing.init.pairing_id).is_none());
    }
}

#[test]
fn cancel_ends_the_pairing() {
    let (mut desk, existing, _) = opened();
    let phone = Phone::ed25519();
    let (claim, code) = pending(&mut desk, &existing, &phone);
    let id = &existing.init.pairing_id;
    // Not without the token.
    assert_eq!(
        desk.cancel(id, &"00".repeat(32), NOW + 7).refusal(),
        PairRefusal::BadToken
    );
    assert!(desk.session(id).is_some());
    desk.cancel(id, &existing.init.claim_token, NOW + 7).ok();
    assert!(desk.session(id).is_none());
    assert_eq!(
        desk.confirm(&existing.confirm_body(&claim.content_hash, &code), NOW + 8),
        Answer::NoSuchPairing
    );
    assert_no_key_added(&desk);
}

#[test]
fn a_new_pairing_replaces_the_accounts_old_one() {
    let mut desk = Desk::new();
    let existing = Existing::start(&mut desk, NOW);
    let phone = Phone::ed25519();
    let (claim, code) = pending(&mut desk, &existing, &phone);
    let again = desk.init_for(&existing.identity.public_key(), NOW + 10, 120);
    assert_ne!(again.pairing_id, existing.init.pairing_id);
    assert_eq!(desk.sessions.len(), 1);
    assert_eq!(
        desk.confirm(&existing.confirm_body(&claim.content_hash, &code), NOW + 11),
        Answer::NoSuchPairing
    );
    assert_no_key_added(&desk);
}

// --- 2. A photographed QR code, and the attacker claims first -----------------------------

#[test]
fn captured_qr_attacker_claims_first() {
    for (victim, attacker) in [
        (Phone::ed25519(), Phone::ed25519()),
        (Phone::p256(), Phone::p256()),
        (Phone::ed25519(), Phone::p256()),
    ] {
        let (mut desk, existing, qr) = opened();

        // The attacker has everything in the QR code, and its claim reaches the relay first.
        let (attacker_envelope, attacker_code) = attacker.answer(&qr, NOW + 3);
        let (victim_envelope, victim_code) = victim.answer(&qr, NOW + 5);
        assert_ne!(attacker_code, victim_code, "one in a million; run again");

        // It is a well-made claim, so the existing device passes it on and the desk holds it.
        let attacker_claim = existing.open(&attacker_envelope, NOW + 4).unwrap();
        let claimed = desk
            .claim(&existing.claim_body(&attacker_claim), NOW + 4)
            .ok();
        assert_eq!(claimed.new_key, attacker.key());
        // The fingerprint on the existing device is not the one on the person's phone.
        assert_ne!(claimed.fingerprint, key_fingerprint(&victim.key()));
        assert_no_key_added(&desk);

        // The real phone's claim comes second: the first one stands, and nothing is replaced.
        let victim_claim = existing.open(&victim_envelope, NOW + 6).unwrap();
        let before = desk.session(&existing.init.pairing_id).cloned();
        assert_eq!(
            desk.claim(&existing.claim_body(&victim_claim), NOW + 6)
                .refusal(),
            PairRefusal::Conflict
        );
        assert_eq!(desk.session(&existing.init.pairing_id).cloned(), before);

        // The attacker cannot confirm its own claim: it has no token, and its confirmation
        // is not signed by the key that opened the pairing.
        let attacker_id = Identity::generate();
        let content = pair_confirm_content(&existing.init.pairing_id, &claimed.claim_hash).unwrap();
        let forged = json!({
            "pairing_id": existing.init.pairing_id,
            "claim_token": hex::encode(random::<32>()),
            "code": attacker_code,
            "confirm_sig": attacker_id.sign_as(SignatureKind::Pair, &content),
        });
        assert_eq!(
            desk.confirm(&forged, NOW + 7).refusal(),
            PairRefusal::BadToken
        );
        assert_no_key_added(&desk);

        // The person types the code their own phone shows. It is not the attacker's claim's
        // code, so nothing is added.
        assert_eq!(
            desk.confirm(
                &existing.confirm_body(&claimed.claim_hash, &victim_code),
                NOW + 20
            )
            .refusal(),
            PairRefusal::WrongCode
        );
        assert_no_key_added(&desk);

        // Trying again does not help: the session ends, and the attacker's key was never in.
        assert_eq!(
            desk.confirm(
                &existing.confirm_body(&claimed.claim_hash, &victim_code),
                NOW + 21
            )
            .refusal(),
            PairRefusal::WrongCode
        );
        assert!(desk.session(&existing.init.pairing_id).is_none());
        assert_eq!(
            desk.confirm(
                &existing.confirm_body(&claimed.claim_hash, &attacker_code),
                NOW + 22
            ),
            Answer::NoSuchPairing
        );
        assert_no_key_added(&desk);
    }
}

// --- 3. A photographed QR code, and no token ----------------------------------------------

#[test]
fn captured_qr_no_token() {
    let attacker = Phone::ed25519();

    // Whatever the attacker offers in place of the token, a well-made claim is refused.
    let (mut desk, existing, qr) = opened();
    let claim = attacker.claim(&qr, NOW + 3);
    let id = existing.init.pairing_id.clone();
    let right = existing.init.claim_token.clone();
    let mut flipped = right.clone().into_bytes();
    flipped[63] = if flipped[63] == b'0' { b'1' } else { b'0' };
    let flipped = String::from_utf8(flipped).unwrap();

    // The body with no token at all is not a claim body.
    assert_eq!(
        desk.claim(&json!({ "pairing_id": id, "claim": claim }), NOW + 3),
        Answer::BadBody
    );
    assert_eq!(desk.session(&id).unwrap().fails(), 0);

    let guesses: Vec<String> = vec![
        String::new(),
        "00".repeat(32),
        flipped,
        right.to_uppercase(),
        right[..62].to_string(),
        format!("{right}00"),
        id.clone(),
        qr.epk.clone(),
        hex::encode(blake3::hash(&hex::decode(&right).unwrap()).as_bytes()),
    ];
    for guess in &guesses {
        // A fresh pairing for each, so each guess is judged alone.
        let (mut desk, existing, qr) = opened();
        let claim = attacker.claim(&qr, NOW + 3);
        let body = json!({
            "pairing_id": existing.init.pairing_id, "claim_token": guess, "claim": claim,
        });
        assert_eq!(
            desk.claim(&body, NOW + 3).refusal(),
            PairRefusal::BadToken,
            "{guess:?}"
        );
        let session = desk.session(&existing.init.pairing_id).unwrap();
        assert_eq!(session.fails(), 1);
        assert_eq!(session.state(), &PairState::Issued);
        assert_no_key_added(&desk);
    }

    // Three failures, of any mix, burn the session: after that even the right token is too
    // late.
    let wrong = |token: &str| json!({ "pairing_id": id, "claim_token": token, "claim": claim });
    assert_eq!(
        desk.claim(&wrong(""), NOW + 3).refusal(),
        PairRefusal::BadToken
    );
    assert_eq!(
        desk.claim(&wrong(&"ab".repeat(32)), NOW + 3).refusal(),
        PairRefusal::BadToken
    );
    assert_eq!(desk.session(&id).unwrap().fails(), 2);
    assert_eq!(u8::try_from(3).unwrap(), MAX_PAIR_FAILS);
    assert_eq!(
        desk.claim(&wrong(&"cd".repeat(32)), NOW + 3).refusal(),
        PairRefusal::BadToken
    );
    assert!(desk.session(&id).is_none());
    assert_eq!(
        desk.claim(&existing.claim_body(&claim), NOW + 4),
        Answer::NoSuchPairing
    );
    assert_no_key_added(&desk);
}

/// A session that was not deleted when it should have been still refuses everything.
#[test]
fn a_closed_session_refuses_every_call() {
    let (mut desk, existing, qr) = opened();
    let phone = Phone::ed25519();
    let claim = phone.claim(&qr, NOW + 3);
    let mut session = desk.sessions.remove(&existing.init.pairing_id).unwrap();
    let token = &existing.init.claim_token;
    for _ in 0..MAX_PAIR_FAILS {
        assert_eq!(
            session.claim("", &claim, NOW + 3, |_| false).unwrap_err(),
            PairRefusal::BadToken
        );
    }
    assert!(session.is_closed());
    assert_eq!(
        session.claim(token, &claim, NOW + 3, |_| false),
        Err(PairRefusal::Closed)
    );
    let confirm = existing.identity.sign_as(
        SignatureKind::Pair,
        &pair_confirm_content(&existing.init.pairing_id, &claim.content_hash).unwrap(),
    );
    let code = pair_code(&claim.content_hash).unwrap();
    assert_eq!(
        session.confirm(token, &code, &confirm, NOW + 3),
        Err(PairRefusal::Closed)
    );
    assert_eq!(session.cancel(token, NOW + 3), Err(PairRefusal::Closed));
    assert_eq!(session.fails(), MAX_PAIR_FAILS);
}

// --- 4. The old device route's request ----------------------------------------------------

#[test]
fn direct_put() {
    let (mut desk, existing, qr) = opened();
    let attacker = Identity::generate();
    let id = existing.init.pairing_id.clone();
    let verified = ServiceRequest::verify(&qr.request, NOW, Legacy::Reject).unwrap();
    let challenge = verified.request.nonce.clone();

    // The old route took a pairing id, a key and a bare signature over the challenge, and the
    // first to arrive won. Here it is not a body any endpoint takes.
    let bare = attacker.sign(&challenge);
    let legacy = json!({
        "pairingId": id, "pubkey": attacker.public_key_hex(), "signature": bare.signature,
    });
    assert_eq!(desk.claim(&legacy, NOW + 1), Answer::BadBody);
    assert_eq!(desk.confirm(&legacy, NOW + 1), Answer::BadBody);
    let snake = json!({
        "pairing_id": id, "pubkey": attacker.public_key_hex(), "signature": bare.signature,
    });
    assert_eq!(desk.claim(&snake, NOW + 1), Answer::BadBody);
    assert_eq!(desk.confirm(&snake, NOW + 1), Answer::BadBody);
    assert_eq!(desk.session(&id).unwrap().fails(), 0);

    // Dressed up as a claim, with no token: refused, and counted.
    let dressed = json!({ "pairing_id": id, "claim_token": "", "claim": bare });
    assert_eq!(
        desk.claim(&dressed, NOW + 1).refusal(),
        PairRefusal::BadToken
    );

    // Even with the token, a bare signature over the challenge is not a claim; nor is a
    // signature over the challenge made as kind `pair`.
    for claim in [bare, attacker.sign_as(SignatureKind::Pair, &challenge)] {
        let refusal = desk.claim(&existing.claim_body(&claim), NOW + 1).refusal();
        assert!(matches!(refusal, PairRefusal::BadClaim(_)), "{refusal:?}");
    }
    assert_eq!(desk.session(&id).unwrap().state(), &PairState::Issued);
    assert_no_key_added(&desk);
}

// --- 5. What a relay can push at the existing device --------------------------------------

#[test]
fn relay_injection() {
    for phone in Phone::both() {
        let (mut desk, existing, qr) = opened();
        let id = existing.init.pairing_id.clone();
        let expected = existing.expected(NOW);
        let good = phone.claim(&qr, NOW + 5);
        let seal = |claim: &SignedMessage| seal_pair_claim(claim, &qr.epk, &id, &random()).unwrap();
        let sealed = seal(&good);

        // Not sealed: the claim itself, or the old message shape.
        assert!(
            existing
                .open(&serde_json::to_string(&good).unwrap(), NOW + 6)
                .is_none()
        );
        let old_shape = json!({ "signature": good.signature, "pubkey": good.author }).to_string();
        assert!(existing.open(&old_shape, NOW + 6).is_none());

        // Sealed to a key the existing device does not hold.
        let other_epk =
            hex::encode(X25519PublicKey::from(&StaticSecret::from(random())).as_bytes());
        let elsewhere = seal_pair_claim(&good, &other_epk, &id, &random()).unwrap();
        assert!(existing.open(&elsewhere, NOW + 6).is_none());

        // Cut short, at every length.
        for cut in 0..sealed.len() {
            assert!(existing.open(&sealed[..cut], NOW + 6).is_none(), "{cut}");
        }
        // The ciphertext cut short but still well formed.
        let mut envelope: Value = serde_json::from_str(&sealed).unwrap();
        let ct = envelope["ct"].as_str().unwrap().to_string();
        for cut in [2, 32, 34, ct.len() / 2, ct.len() - 2] {
            envelope["ct"] = json!(ct[..cut]);
            assert!(existing.open(&envelope.to_string(), NOW + 6).is_none());
        }

        // Too long: padding past the limit, and a claim too big to seal at all.
        let padded = format!("{sealed}{}", " ".repeat(4097 - sealed.len()));
        assert!(existing.open(&padded, NOW + 6).is_none());
        let huge = phone.sign_as(SignatureKind::Pair, &"x".repeat(5000));
        assert!(seal_pair_claim(&huge, &qr.epk, &id, &random()).is_err());
        let long = phone.sign_as(
            SignatureKind::Pair,
            &format!("{}{}", good.content, " ".repeat(1025 - good.content.len())),
        );
        assert!(seal_pair_claim(&long, &qr.epk, &id, &random()).is_err());
        assert!(verify_pair_claim(&long, &expected, NOW + 6).is_err());

        // Well sealed, by someone who has the QR code, but the claim is for something else.
        // `change` rewrites one field of a good claim, signed again by the phone's key.
        let change = |field: &str, value: Value| {
            let mut content: Value = serde_json::from_str(&good.content).unwrap();
            content[field] = value;
            phone.sign_as(SignatureKind::Pair, &content.to_string())
        };
        let other = Phone::ed25519();
        let mut cases = vec![
            (
                "origin",
                change("origin", json!("https://other.example.com")),
            ),
            ("pairing", change("pairing_id", json!("ab".repeat(16)))),
            ("request", change("request", json!("cd".repeat(32)))),
            ("challenge", change("challenge", json!("ef".repeat(32)))),
            // Signed by the phone, naming another key.
            ("pubkey", change("pubkey", json!(other.key().to_wire()))),
            ("ts", change("ts", json!(NOW - 61))),
            ("late ts", change("ts", json!(NOW + 121))),
            ("nonce", change("nonce", json!("zz".repeat(16)))),
        ];
        // Naming the phone's key, signed by another.
        cases.push(("author", other.sign_as(SignatureKind::Pair, &good.content)));
        // The author swapped after signing.
        let mut swapped = good.clone();
        swapped.author = other.key().to_wire();
        cases.push(("swapped author", swapped));
        for (what, claim) in &cases {
            assert!(
                verify_pair_claim(claim, &expected, NOW + 6).is_err(),
                "{what}"
            );
            // The existing device drops it.
            assert!(existing.open(&seal(claim), NOW + 6).is_none(), "{what}");
            // And if it did not, the desk would refuse it and change nothing.
            let before = desk.session(&id).cloned();
            let refusal = desk.claim(&existing.claim_body(claim), NOW + 6).refusal();
            assert!(
                matches!(refusal, PairRefusal::BadClaim(_)),
                "{what}: {refusal:?}"
            );
            assert_eq!(desk.session(&id).cloned(), before, "{what}");
        }

        // The good claim goes through, once.
        let claim = existing.open(&sealed, NOW + 6).unwrap();
        desk.claim(&existing.claim_body(&claim), NOW + 6).ok();
        // A second claim, the same or another, is a conflict and replaces nothing.
        let second = other.claim(&qr, NOW + 7);
        for again in [&claim, &second] {
            let before = desk.session(&id).cloned();
            assert_eq!(
                desk.claim(&existing.claim_body(again), NOW + 7).refusal(),
                PairRefusal::Conflict
            );
            assert_eq!(desk.session(&id).cloned(), before);
        }
        assert_no_key_added(&desk);
    }
}

/// A key that already belongs to an account, this one or another, cannot be claimed.
#[test]
fn a_registered_key_is_refused() {
    let (mut desk, existing, qr) = opened();
    let phone = Phone::ed25519();
    desk.keys
        .insert(phone.key().to_wire(), "account-0002".into());
    let claim = phone.claim(&qr, NOW + 5);
    assert_eq!(
        desk.claim(&existing.claim_body(&claim), NOW + 6).refusal(),
        PairRefusal::KeyRegistered
    );
    assert_eq!(
        desk.session(&existing.init.pairing_id).unwrap().state(),
        &PairState::Issued
    );
    assert_eq!(desk.keys.len(), 1);
}

// --- 6. A relay that reads, keeps and changes everything ----------------------------------

#[test]
fn malicious_relay() {
    for phone in Phone::both() {
        let (mut desk, existing, qr) = opened();
        let id = existing.init.pairing_id.clone();
        let claim = phone.claim(&qr, NOW + 5);
        let code = pair_code(&claim.content_hash).unwrap();
        // All the relay ever holds.
        let envelope = seal_pair_claim(&claim, &qr.epk, &id, &random()).unwrap();

        // It shows nothing of the claim: not the key, not the hash the code is made from, not
        // the signature.
        let seen: Value = serde_json::from_str(&envelope).unwrap();
        let fields: Vec<&String> = seen.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["ct", "e", "iv", "v"]);
        let key_hex = phone.key().to_wire().replace("p256:", "");
        for secret in [&key_hex, &claim.content_hash, &claim.signature, &code] {
            assert!(!envelope.contains(secret.as_str()));
        }
        assert!(!envelope.contains("keystone.pair"));

        // The relay cannot open it: not with keys of its own, not with what it can see (the
        // sender's public key, the pairing id).
        let e: [u8; 32] = hex::decode(seen["e"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let mut id_as_key = [0u8; 32];
        id_as_key[..16].copy_from_slice(&hex::decode(&id).unwrap());
        for guess in [random(), random(), e, id_as_key, [0u8; 32]] {
            assert!(open_pair_envelope(&envelope, &guess, &id).is_err());
        }

        // Changing any one byte of any field breaks it.
        for field in ["e", "iv", "ct"] {
            let original = seen[field].as_str().unwrap();
            for at in [0, original.len() / 2, original.len() - 1] {
                let mut bytes = original.as_bytes().to_vec();
                bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
                let mut changed = seen.clone();
                changed[field] = json!(String::from_utf8(bytes).unwrap());
                assert!(
                    existing.open(&changed.to_string(), NOW + 6).is_none(),
                    "{field} {at}"
                );
            }
        }

        // Kept and played into another pairing of the same account: sealed for the old one.
        let mut other_desk = Desk::new();
        let mut later = Existing::start(&mut other_desk, NOW + 30);
        later.esk = existing.esk;
        assert!(later.open(&envelope, NOW + 31).is_none());

        // Held back while the relay sends a claim of its own. Without the QR code it has no
        // key to seal to; give it the QR code too, the worst case. Its claim is held by the
        // desk, but its code is not the one on the person's phone.
        let relay_phone = Phone::ed25519();
        let (relay_envelope, relay_code) = relay_phone.answer(&qr, NOW + 5);
        assert_ne!(relay_code, code, "one in a million; run again");
        let relay_claim = existing.open(&relay_envelope, NOW + 6).unwrap();
        let claimed = desk.claim(&existing.claim_body(&relay_claim), NOW + 6).ok();
        assert_eq!(
            desk.confirm(&existing.confirm_body(&claimed.claim_hash, &code), NOW + 9)
                .refusal(),
            PairRefusal::WrongCode
        );
        assert_no_key_added(&desk);
    }
}

/// The code is made from the whole claim. Change the nonce, the key, the origin or the
/// request, and it is another code. So a relay that cannot read the phone's claim cannot
/// build one of its own with the same code, except by a one-in-a-million guess, and a guess
/// costs it the session.
#[test]
fn the_code_changes_with_every_part_of_the_claim() {
    const ROUNDS: usize = 300;
    let request_hash = |i: usize| blake3::hash(format!("request {i}").as_bytes()).to_hex();
    let expected = |origin: &str, request: &str| PairExpected {
        origin: origin.into(),
        pairing_id: "ab".repeat(16),
        challenge: "cd".repeat(32),
        request_hash: request.into(),
        issued_at: NOW,
        expires_at: NOW + 120,
    };
    let base_key = Identity::generate().public_key();
    let p256_key = Phone::p256().key();
    let base_nonce = [7u8; 16];
    let base_origin = "https://desk.example.com";
    let base_request = request_hash(0).to_string();
    let code_of = |origin: &str, request: &str, key: &PublicKey, nonce: &[u8; 16]| {
        let content = pair_content(&expected(origin, request), key, nonce, NOW + 1).unwrap();
        let hash = blake3::hash(content.as_bytes()).to_hex().to_string();
        (hash.clone(), pair_code(&hash).unwrap())
    };
    let (base_hash, base_code) = code_of(base_origin, &base_request, &base_key, &base_nonce);
    // The same inputs give the same code: it is a function of the claim and nothing else.
    assert_eq!(
        code_of(base_origin, &base_request, &base_key, &base_nonce).1,
        base_code
    );

    let mut same_code = 0;
    let mut seen = std::collections::HashSet::new();
    let mut check = |(hash, code): (String, String)| {
        assert_ne!(hash, base_hash);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        same_code += usize::from(code == base_code);
        seen.insert(code);
    };
    for i in 1..=ROUNDS {
        // One part changes at a time.
        check(code_of(
            base_origin,
            &base_request,
            &base_key,
            &random::<16>(),
        ));
        let key = if i % 2 == 0 {
            Identity::generate().public_key()
        } else {
            Phone::p256().key()
        };
        check(code_of(base_origin, &base_request, &key, &base_nonce));
        check(code_of(
            &format!("https://desk{i}.example.com"),
            &base_request,
            &base_key,
            &base_nonce,
        ));
        check(code_of(
            base_origin,
            &request_hash(i),
            &base_key,
            &base_nonce,
        ));
    }
    check(code_of(base_origin, &base_request, &p256_key, &base_nonce));
    // 1201 other claims against one code: two or more matches is one in a million.
    assert!(same_code <= 1, "{same_code} codes matched");
    // And the codes are spread out, not a handful of values.
    assert!(seen.len() > 1150, "{} distinct codes", seen.len());
}

// --- 7. Replays ---------------------------------------------------------------------------

#[test]
fn replay() {
    for phone in Phone::both() {
        let mut desk = Desk::new();
        let existing = Existing::start(&mut desk, NOW);
        let qr = existing.qr();
        let (envelope, code) = phone.answer(&qr, NOW + 5);
        let claim = existing.open(&envelope, NOW + 6).unwrap();
        let claim_body = existing.claim_body(&claim);
        desk.claim(&claim_body, NOW + 6).ok();
        let confirm_body = existing.confirm_body(&claim.content_hash, &code);
        desk.confirm(&confirm_body, NOW + 10).ok();
        assert_eq!(desk.keys.len(), 1);
        assert_eq!(desk.events.len(), 1);

        // Every message again, against the finished pairing: it no longer exists.
        assert_eq!(desk.claim(&claim_body, NOW + 11), Answer::NoSuchPairing);
        assert_eq!(desk.confirm(&confirm_body, NOW + 11), Answer::NoSuchPairing);
        assert_eq!(
            desk.cancel(
                &existing.init.pairing_id,
                &existing.init.claim_token,
                NOW + 11
            ),
            Answer::NoSuchPairing
        );
        assert_eq!(desk.events.len(), 1);

        // The same device opens a new pairing. Everything from the old one is offered again.
        let mut next = Existing {
            identity: Identity::from_private_key_hex(&existing.identity.private_key_hex()).unwrap(),
            esk: existing.esk,
            init: desk.init_for(&existing.identity.public_key(), NOW + 20, 120),
        };
        let id = next.init.pairing_id.clone();
        // The old envelope does not open for the new pairing, even with the same one-time key.
        assert!(next.open(&envelope, NOW + 21).is_none());
        // The old claim, old token: wrong token.
        let old_token = json!({
            "pairing_id": id, "claim_token": existing.init.claim_token, "claim": claim,
        });
        assert_eq!(
            desk.claim(&old_token, NOW + 21).refusal(),
            PairRefusal::BadToken
        );
        // The old claim, new token: it answers the old request.
        let refusal = desk.claim(&next.claim_body(&claim), NOW + 21).refusal();
        assert!(matches!(refusal, PairRefusal::BadClaim(_)), "{refusal:?}");
        // The old confirmation before any claim: nothing is claimed.
        let mut old_confirm = confirm_body.clone();
        old_confirm["pairing_id"] = json!(id);
        old_confirm["claim_token"] = json!(next.init.claim_token);
        assert_eq!(
            desk.confirm(&old_confirm, NOW + 21).refusal(),
            PairRefusal::NotClaimed
        );
        assert_eq!(desk.keys.len(), 1);

        // The phone's key is on the account now, so a fresh claim for it is refused too.
        next.esk = random();
        next.init = desk.init_for(&existing.identity.public_key(), NOW + 30, 120);
        let fresh = phone.claim(&next.qr(), NOW + 31);
        assert_eq!(
            desk.claim(&next.claim_body(&fresh), NOW + 31).refusal(),
            PairRefusal::KeyRegistered
        );

        // Another phone claims the new pairing, and the old confirmation is offered for it:
        // it names the old pairing and the old claim.
        let another = Phone::ed25519();
        let (other_claim, other_code) = pending(&mut desk, &next_at(&next), &another);
        let mut stale = confirm_body.clone();
        stale["pairing_id"] = json!(next.init.pairing_id);
        stale["claim_token"] = json!(next.init.claim_token);
        stale["code"] = json!(other_code);
        let refusal = desk.confirm(&stale, NOW + 40).refusal();
        assert!(matches!(refusal, PairRefusal::BadConfirm(_)), "{refusal:?}");
        // A confirmation for this pairing but for the old claim.
        let content = pair_confirm_content(&next.init.pairing_id, &claim.content_hash).unwrap();
        stale["confirm_sig"] = json!(next.identity.sign_as(SignatureKind::Pair, &content));
        let refusal = desk.confirm(&stale, NOW + 40).refusal();
        assert!(matches!(refusal, PairRefusal::BadConfirm(_)), "{refusal:?}");
        assert_eq!(desk.keys.len(), 1);
        assert_ne!(other_claim.content_hash, claim.content_hash);
    }
}

/// `pending` reads its clock from `NOW`; a pairing opened at `NOW + 30` is still open then.
fn next_at(next: &Existing) -> Existing {
    Existing {
        identity: Identity::from_private_key_hex(&next.identity.private_key_hex()).unwrap(),
        esk: next.esk,
        init: next.init.clone(),
    }
}

// --- 8. Late and long-lived pairings ------------------------------------------------------

#[test]
fn expired() {
    let init_key = Identity::generate().public_key();
    let issue = |lifetime_secs| {
        PairingSession::issue(
            &PairIssue {
                service: "Front desk",
                origin: ORIGIN,
                relay: RELAY,
                account: ACCOUNT,
                init_key: &init_key,
                lifetime_secs,
            },
            &random(),
            NOW,
        )
    };
    // A pairing longer than 120 seconds is refused when it is issued.
    assert!(issue(120).is_ok());
    for too_long in [121, 600, u64::MAX] {
        let err = issue(too_long).unwrap_err();
        assert!(matches!(err, KeystoneError::Pairing(_)), "{err}");
    }
    assert!(issue(0).is_err());
    let id = "ab".repeat(16);
    assert!(ServiceRequest::new_pair("Front desk", ORIGIN, RELAY, &id, &[1; 32], NOW, 120).is_ok());
    assert!(
        ServiceRequest::new_pair("Front desk", ORIGIN, RELAY, &id, &[1; 32], NOW, 121).is_err()
    );

    // And refused when it is verified, however it was made: a service that signs one by hand
    // gets nowhere.
    let desk_key = Identity::generate();
    let mut by_hand = serde_json::to_value(issue(120).unwrap().request).unwrap();
    by_hand["expires_at"] = json!(NOW + 121);
    let signed = desk_key.sign_as(SignatureKind::Request, &by_hand.to_string());
    for legacy in [Legacy::Accept, Legacy::Reject] {
        assert!(ServiceRequest::verify(&signed, NOW, legacy).is_err());
    }
    by_hand["expires_at"] = json!(NOW + 120);
    let signed = desk_key.sign_as(SignatureKind::Request, &by_hand.to_string());
    assert!(ServiceRequest::verify(&signed, NOW, Legacy::Reject).is_ok());
    // What a claim is checked against is held to the same limit.
    let mut long =
        PairExpected::from_request(&ServiceRequest::verify(&signed, NOW, Legacy::Reject).unwrap())
            .unwrap();
    long.expires_at = NOW + 121;
    let phone = Phone::ed25519();
    assert!(pair_content(&long, &phone.key(), &random(), NOW).is_err());

    for phone in Phone::both() {
        // A claim one second late: refused, and the session is gone.
        let (mut desk, existing, qr) = opened();
        let claim = phone.claim(&qr, NOW + 100);
        assert_eq!(
            desk.claim(&existing.claim_body(&claim), NOW + 121)
                .refusal(),
            PairRefusal::Expired
        );
        assert!(desk.session(&existing.init.pairing_id).is_none());
        // The existing device would not have passed it on either.
        let envelope =
            seal_pair_claim(&claim, &qr.epk, &existing.init.pairing_id, &random()).unwrap();
        assert!(existing.open(&envelope, NOW + 120).is_some());
        assert!(existing.open(&envelope, NOW + 121).is_none());

        // A claim in the last second is in time; the confirmation one second late is not.
        let (mut desk, existing, qr) = opened();
        let (envelope, code) = phone.answer(&qr, NOW + 119);
        let claim = existing.open(&envelope, NOW + 120).unwrap();
        desk.claim(&existing.claim_body(&claim), NOW + 120).ok();
        assert_eq!(
            desk.confirm(
                &existing.confirm_body(&claim.content_hash, &code),
                NOW + 121
            )
            .refusal(),
            PairRefusal::Expired
        );
        assert!(desk.session(&existing.init.pairing_id).is_none());
        assert_no_key_added(&desk);

        // In the last second, both are in time.
        let (mut desk, existing, qr) = opened();
        let (envelope, code) = phone.answer(&qr, NOW + 120);
        let claim = existing.open(&envelope, NOW + 120).unwrap();
        desk.claim(&existing.claim_body(&claim), NOW + 120).ok();
        desk.confirm(
            &existing.confirm_body(&claim.content_hash, &code),
            NOW + 120,
        )
        .ok();
        assert_eq!(desk.keys.len(), 1);

        // A claim whose own time is outside the pairing: a clock far off, or a claim made
        // for later.
        let (mut desk, existing, qr) = opened();
        let expected = existing.expected(NOW);
        for ts in [0, NOW - 61, NOW + 121, u64::MAX] {
            assert!(pair_content(&expected, &phone.key(), &random(), ts).is_err());
            let mut content: Value =
                serde_json::from_str(&phone.claim(&qr, NOW + 1).content).unwrap();
            content["ts"] = json!(ts);
            let claim = phone.sign_as(SignatureKind::Pair, &content.to_string());
            let refusal = desk.claim(&existing.claim_body(&claim), NOW + 5).refusal();
            assert!(
                matches!(refusal, PairRefusal::BadClaim(_)),
                "{ts}: {refusal:?}"
            );
        }
        // An expired pairing with a wrong token is still a wrong token: nothing is learned.
        let wrong = json!({
            "pairing_id": existing.init.pairing_id, "claim_token": "00".repeat(32),
            "claim": phone.claim(&qr, NOW + 1),
        });
        assert_eq!(
            desk.claim(&wrong, NOW + 500).refusal(),
            PairRefusal::BadToken
        );
        assert_no_key_added(&desk);
    }
}

// --- 9. Wrong codes -----------------------------------------------------------------------

#[test]
fn wrong_code() {
    for phone in Phone::both() {
        // Three wrong codes end the pairing. The right code after that is too late.
        let (mut desk, existing, _) = opened();
        let (claim, code) = pending(&mut desk, &existing, &phone);
        let id = existing.init.pairing_id.clone();
        let wrong = format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000);
        for strike in 1..=3 {
            assert_eq!(
                desk.confirm(
                    &existing.confirm_body(&claim.content_hash, &wrong),
                    NOW + 10
                )
                .refusal(),
                PairRefusal::WrongCode
            );
            assert_no_key_added(&desk);
            match desk.session(&id) {
                Some(session) => {
                    assert_eq!(session.fails(), strike);
                    // Still pending, with the same claim: a failure changes only the count.
                    assert!(
                        matches!(session.state(), PairState::Pending { claim_hash, .. }
                        if *claim_hash == claim.content_hash)
                    );
                }
                None => assert_eq!(strike, 3),
            }
        }
        assert_eq!(
            desk.confirm(&existing.confirm_body(&claim.content_hash, &code), NOW + 11),
            Answer::NoSuchPairing
        );
        assert_no_key_added(&desk);

        // Two wrong codes, then the right one: a person may mistype.
        let (mut desk, existing, _) = opened();
        let (claim, code) = pending(&mut desk, &existing, &phone);
        for _ in 0..2 {
            desk.confirm(
                &existing.confirm_body(&claim.content_hash, &wrong),
                NOW + 10,
            )
            .refusal();
        }
        desk.confirm(&existing.confirm_body(&claim.content_hash, &code), NOW + 11)
            .ok();
        assert_eq!(desk.keys.len(), 1);

        // Nothing but the six digits is the code.
        let near = [
            String::new(),
            code[..5].to_string(),
            format!("{code}0"),
            format!(" {code}"),
            format!("{code}\n"),
            format!("+{}", &code[1..]),
            code.replace(|c: char| c.is_ascii_digit(), "a"),
            claim.content_hash.clone(),
        ];
        for typed in &near {
            let (mut desk, existing, _) = opened();
            let (claim, _) = pending(&mut desk, &existing, &phone);
            assert_eq!(
                desk.confirm(&existing.confirm_body(&claim.content_hash, typed), NOW + 10)
                    .refusal(),
                PairRefusal::WrongCode,
                "{typed:?}"
            );
            assert_no_key_added(&desk);
        }

        // Failures of every sort share the one count: a wrong token, a confirm before any
        // claim, a wrong code.
        let (mut desk, existing, qr) = opened();
        let id = existing.init.pairing_id.clone();
        let early = existing.confirm_body(&"ab".repeat(32), "000000");
        assert_eq!(
            desk.confirm(&early, NOW + 1).refusal(),
            PairRefusal::NotClaimed
        );
        let mut no_token = early.clone();
        no_token["claim_token"] = json!("");
        assert_eq!(
            desk.confirm(&no_token, NOW + 1).refusal(),
            PairRefusal::BadToken
        );
        assert_eq!(desk.session(&id).unwrap().fails(), 2);
        let claim = phone.claim(&qr, NOW + 2);
        desk.claim(&existing.claim_body(&claim), NOW + 3).ok();
        assert_eq!(
            desk.confirm(&existing.confirm_body(&claim.content_hash, &wrong), NOW + 4)
                .refusal(),
            PairRefusal::WrongCode
        );
        assert!(desk.session(&id).is_none());
        assert_no_key_added(&desk);
    }
}

// --- 10. The wrong kind, and the wrong key ------------------------------------------------

#[test]
fn kind_checks() {
    for phone in Phone::both() {
        let (mut desk, existing, qr) = opened();
        let id = existing.init.pairing_id.clone();
        let expected = existing.expected(NOW);
        let good = phone.claim(&qr, NOW + 5);

        // A claim signed as any other kind is not a claim.
        for kind in SignatureKind::ALL {
            let claim = phone.sign_as(kind, &good.content);
            let result = verify_pair_claim(&claim, &expected, NOW + 6);
            assert_eq!(result.is_ok(), kind == SignatureKind::Pair, "{kind}");
            if kind == SignatureKind::Pair {
                continue;
            }
            let refusal = desk.claim(&existing.claim_body(&claim), NOW + 6).refusal();
            assert!(matches!(refusal, PairRefusal::BadClaim(_)), "{kind}");
        }
        assert_eq!(desk.session(&id).unwrap().state(), &PairState::Issued);

        // The pair request cannot be approved, so an approval can never stand in for a claim.
        let verified = ServiceRequest::verify(&qr.request, NOW, Legacy::Reject).unwrap();
        let person = Identity::generate();
        let err = verified.approve(&person).unwrap_err();
        assert!(err.to_string().contains("pair claim"), "{err}");
        assert!(verified.approval_content().is_err());
        assert!(verified.passkey_challenge().is_err());
        // An approval built by hand for it is refused by the service's own check.
        let by_hand = json!({
            "kind": "keystone.approval", "v": 1, "request": verified.hash,
            "service_key": verified.service_key.to_wire(), "purpose": "pair",
        });
        let approval = person.sign_as(SignatureKind::Approval, &by_hand.to_string());
        for legacy in [Legacy::Accept, Legacy::Reject] {
            assert!(verify_approval(&approval, &qr.request, NOW, legacy).is_err());
        }
        // And it is not a claim.
        let refusal = desk
            .claim(&existing.claim_body(&approval), NOW + 6)
            .refusal();
        assert!(matches!(refusal, PairRefusal::BadClaim(_)));

        // Now a real claim is pending, and the confirmation is what is attacked.
        desk.claim(&existing.claim_body(&good), NOW + 6).ok();
        let code = pair_code(&good.content_hash).unwrap();
        let content = pair_confirm_content(&id, &good.content_hash).unwrap();
        let init_key = existing.identity.public_key();
        let body = |confirm_sig: &SignedMessage| {
            json!({
                "pairing_id": id, "claim_token": existing.init.claim_token,
                "code": code, "confirm_sig": confirm_sig,
            })
        };
        let refused = |desk: &mut Desk, confirm_sig: &SignedMessage, what: &str| {
            assert!(
                verify_pair_confirm(confirm_sig, &init_key, &id, &good.content_hash).is_err(),
                "{what}"
            );
            let refusal = desk.confirm(&body(confirm_sig), NOW + 7).refusal();
            assert!(
                matches!(refusal, PairRefusal::BadConfirm(_)),
                "{what}: {refusal:?}"
            );
            assert_no_key_added(desk);
        };

        // Signed by a key other than the one that opened the pairing: a stranger's, or the
        // new device's own. (With the token and the right code, the worst case.)
        let stranger = Identity::generate();
        refused(
            &mut desk,
            &stranger.sign_as(SignatureKind::Pair, &content),
            "a stranger",
        );
        refused(
            &mut desk,
            &phone.sign_as(SignatureKind::Pair, &content),
            "the new device",
        );
        // That was two failures. The rest are tried on a copy of the pairing each.
        let rest: Vec<(&str, SignedMessage)> = vec![
            // The claim offered as its own confirmation.
            ("the claim", good.clone()),
            // Signed by the right key, as other kinds.
            (
                "as signin",
                existing.identity.sign_as(SignatureKind::SignIn, &content),
            ),
            (
                "as approval",
                existing.identity.sign_as(SignatureKind::Approval, &content),
            ),
            (
                "as request",
                existing.identity.sign_as(SignatureKind::Request, &content),
            ),
            // In the old form, with no kind.
            ("old form", existing.identity.sign(&content)),
            // The right key signs claim content: both are kind `pair`, and still not the same.
            (
                "claim content",
                existing
                    .identity
                    .sign_as(SignatureKind::Pair, &good.content),
            ),
        ];
        for (what, confirm_sig) in &rest {
            // The same pairing, rebuilt at the point where the claim is pending.
            let mut session = pending_session(&existing, &good);
            let result = session.confirm(&existing.init.claim_token, &code, confirm_sig, NOW + 7);
            assert!(
                matches!(result, Err(PairRefusal::BadConfirm(_))),
                "{what}: {result:?}"
            );
            assert_eq!(session.fails(), 1);
            assert!(matches!(session.state(), PairState::Pending { .. }));
            assert!(
                verify_pair_confirm(confirm_sig, &init_key, &id, &good.content_hash).is_err(),
                "{what}"
            );
        }

        // A confirmation offered as a claim, and the old form of a claim.
        let confirm_sig = existing.identity.sign_as(SignatureKind::Pair, &content);
        assert!(verify_pair_claim(&confirm_sig, &expected, NOW + 6).is_err());
        let old_form = match &phone {
            Phone::Ed25519(identity) => identity.sign(&good.content),
            Phone::P256(sk) => {
                let signature: Signature = sk.sign(good.content_hash.as_bytes());
                let signature = signature.normalize_s().unwrap_or(signature);
                SignedMessage {
                    signature: hex::encode(signature.to_bytes()),
                    ..good.clone()
                }
            }
        };
        // It is a good signature in the old form.
        assert!(old_form.verify().is_ok());
        assert!(verify_pair_claim(&old_form, &expected, NOW + 6).is_err());

        // The real confirmation still works: two failures are not three.
        desk.confirm(&body(&confirm_sig), NOW + 8).ok();
        assert_eq!(desk.keys.len(), 1);
    }
}

/// A session for `existing`'s pairing with `claim` pending, rebuilt from its stored form.
fn pending_session(existing: &Existing, claim: &SignedMessage) -> PairingSession {
    let verified = ServiceRequest::verify(&existing.init.request, NOW, Legacy::Reject).unwrap();
    let token: [u8; 32] = hex::decode(&existing.init.claim_token)
        .unwrap()
        .try_into()
        .unwrap();
    let stored = json!({
        "pairing_id": existing.init.pairing_id,
        "token_hash": blake3::hash(&token).to_hex().to_string(),
        "account": ACCOUNT,
        "init_key": existing.identity.public_key().to_wire(),
        "origin": ORIGIN,
        "challenge": verified.request.nonce,
        "request_hash": verified.hash,
        "issued_at": verified.request.issued_at,
        "expires_at": verified.request.expires_at,
        "fails": 0,
        "state": { "state": "issued" },
    });
    let mut session: PairingSession = serde_json::from_value(stored).unwrap();
    session
        .claim(&existing.init.claim_token, claim, NOW + 6, |_| false)
        .unwrap();
    session
}
