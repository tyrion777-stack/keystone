//! Pairing against the shared vectors (`test-vectors/pairing.json`, built by
//! `test-vectors/tools/gen_pairing.py` without any of this crate's code), through the public
//! API only. Every implementation must agree on every case.

use keystone_core::pair::{PAIR_ISSUE_RANDOM_BYTES, PAIR_SEAL_RANDOM_BYTES};
use keystone_core::{
    Legacy, PairExpected, PairIssue, PairingSession, PublicKey, Purpose, ServiceRequest,
    SignedMessage, VerifiedRequest, open_pair_envelope, pair_code, pair_confirm_content,
    pair_content, seal_pair_claim, verify_pair_claim, verify_pair_confirm,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/pairing.json")).unwrap()
}

fn msg(v: &Value) -> SignedMessage {
    serde_json::from_value(v.clone()).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(text(v)).unwrap().try_into().unwrap()
}

fn request(file: &Value) -> VerifiedRequest {
    let now = file["now"].as_u64().unwrap();
    ServiceRequest::verify(&msg(&file["request"]), now, Legacy::Reject).unwrap()
}

#[test]
fn request_vectors() {
    let file = vectors();
    let cases = file["requests"].as_array().unwrap();
    assert!(cases.len() >= 25);
    for case in cases {
        let name = text(&case["name"]);
        let now = case["now"].as_u64().unwrap();
        for legacy in [Legacy::Accept, Legacy::Reject] {
            let result = ServiceRequest::verify(&msg(&case["signed"]), now, legacy);
            assert_eq!(
                result.is_ok(),
                case["valid"].as_bool().unwrap(),
                "{name} ({legacy:?}): {result:?}"
            );
        }
    }
}

#[test]
fn the_issued_request_is_a_pair_request_that_cannot_be_approved() {
    let file = vectors();
    let verified = request(&file);
    assert_eq!(verified.request.purpose, Purpose::Pair);
    assert_eq!(
        verified.request.pairing_id.as_deref(),
        file["issue"]["pairing_id"].as_str()
    );
    assert_eq!(verified.request.channel, verified.request.pairing_id);
    assert!(verified.approval_content().is_err());
    assert!(verified.passkey_challenge().is_err());
    assert!(
        verified
            .approve(&keystone_core::Identity::generate())
            .is_err()
    );
}

#[test]
fn issue_vector() {
    let file = vectors();
    let issue = &file["issue"];
    let init_key = PublicKey::from_wire(text(&issue["init_key"])).unwrap();
    let random: [u8; PAIR_ISSUE_RANDOM_BYTES] = bytes(&issue["random_hex"]);
    let issued = PairingSession::issue(
        &PairIssue {
            service: text(&issue["service"]),
            origin: text(&issue["origin"]),
            relay: text(&issue["relay"]),
            account: text(&issue["account"]),
            init_key: &init_key,
            lifetime_secs: issue["lifetime_secs"].as_u64().unwrap(),
        },
        &random,
        issue["now"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(issued.pairing_id, text(&issue["pairing_id"]));
    assert_eq!(issued.claim_token, text(&issue["claim_token"]));
    assert_eq!(issued.request.nonce, text(&issue["nonce"]));
    assert_eq!(
        serde_json::to_string(&issued.request).unwrap(),
        text(&issue["request_content"])
    );
    // What the session expects of a claim is what the signed request says.
    assert_eq!(
        issued.session.expected(),
        PairExpected::from_request(&request(&file)).unwrap()
    );
    // The session holds the token's hash and never the token.
    let stored = serde_json::to_string(&issued.session).unwrap();
    assert!(stored.contains(text(&issue["token_hash"])));
    assert!(!stored.contains(text(&issue["claim_token"])));
    assert!(!format!("{issued:?}").contains(text(&issue["claim_token"])));
}

#[test]
fn claim_content_vectors() {
    let file = vectors();
    let expected = PairExpected::from_request(&request(&file)).unwrap();
    let cases = file["claim_contents"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let key = PublicKey::from_wire(text(&case["pubkey"])).unwrap();
        let built = pair_content(
            &expected,
            &key,
            &bytes(&case["nonce"]),
            case["ts"].as_u64().unwrap(),
        )
        .unwrap();
        assert_eq!(built, text(&case["content"]), "{}", case["alg"]);
    }
}

#[test]
fn claim_vectors() {
    let file = vectors();
    let expected = PairExpected::from_request(&request(&file)).unwrap();
    let cases = file["claims"].as_array().unwrap();
    assert!(cases.len() >= 77);
    let mut valid = [0, 0];
    for case in cases {
        let name = text(&case["name"]);
        let now = case["now"].as_u64().unwrap();
        let result = verify_pair_claim(&msg(&case["claim"]), &expected, now);
        assert_eq!(
            result.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{name}: {result:?}"
        );
        let Ok(claim) = result else { continue };
        assert_eq!(claim.new_key.to_wire(), text(&case["new_key"]), "{name}");
        assert_eq!(claim.claim_hash, text(&case["claim_hash"]), "{name}");
        assert_eq!(claim.fingerprint, text(&case["fingerprint"]), "{name}");
        assert_eq!(
            pair_code(&claim.claim_hash).unwrap(),
            text(&case["code"]),
            "{name}"
        );
        valid[usize::from(case["alg"] == "p256")] += 1;
    }
    // Both kinds of phone key.
    assert!(valid[0] >= 5 && valid[1] >= 5, "{valid:?}");
}

#[test]
fn code_vectors() {
    let file = vectors();
    let cases = file["codes"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for case in cases {
        let code = pair_code(text(&case["claim_hash"])).unwrap();
        assert_eq!(code, text(&case["code"]));
        assert_eq!(code.len(), 6);
    }
    assert!(cases.iter().any(|c| text(&c["code"]).starts_with("00000")));
    for case in file["bad_code_inputs"].as_array().unwrap() {
        assert!(
            pair_code(text(&case["claim_hash"])).is_err(),
            "{}",
            case["note"]
        );
    }
}

#[test]
fn confirm_vectors() {
    let file = vectors();
    let content = &file["confirm_content"];
    assert_eq!(
        pair_confirm_content(text(&content["pairing_id"]), text(&content["claim_hash"])).unwrap(),
        text(&content["content"])
    );
    let cases = file["confirms"].as_array().unwrap();
    assert!(cases.len() >= 17);
    for case in cases {
        let result = verify_pair_confirm(
            &msg(&case["confirm"]),
            &PublicKey::from_wire(text(&case["init_key"])).unwrap(),
            text(&case["pairing_id"]),
            text(&case["claim_hash"]),
        );
        assert_eq!(
            result.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{}: {result:?}",
            case["name"]
        );
    }
}

#[test]
fn seal_vectors() {
    let file = vectors();
    let esk: [u8; 32] = bytes(&file["keys"]["esk_x25519_private_hex"]);
    let cases = file["seals"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let random: [u8; PAIR_SEAL_RANDOM_BYTES] = bytes(&case["random_hex"]);
        let pairing_id = text(&case["pairing_id"]);
        let claim = msg(&case["claim"]);
        let sealed = seal_pair_claim(&claim, text(&case["epk"]), pairing_id, &random).unwrap();
        assert_eq!(sealed, text(&case["envelope"]), "{}", case["alg"]);
        let opened = open_pair_envelope(&sealed, &esk, pairing_id).unwrap();
        assert_eq!(serde_json::to_value(&opened).unwrap(), case["claim"]);
    }
}

#[test]
fn envelope_vectors() {
    let file = vectors();
    let esk: [u8; 32] = bytes(&file["keys"]["esk_x25519_private_hex"]);
    let cases = file["envelopes"].as_array().unwrap();
    assert!(cases.len() >= 35);
    for case in cases {
        let name = text(&case["name"]);
        let result = open_pair_envelope(text(&case["envelope"]), &esk, text(&case["pairing_id"]));
        assert_eq!(
            result.is_ok(),
            case["valid"].as_bool().unwrap(),
            "{name}: {result:?}"
        );
        if let Ok(claim) = result {
            assert_eq!(
                serde_json::to_value(&claim).unwrap(),
                case["claim"],
                "{name}"
            );
        }
    }
}

/// A session is stored between calls, so it must come back from its own JSON unchanged, and
/// refuse JSON that is not one.
#[test]
fn a_session_survives_storage() {
    let file = vectors();
    let issue = &file["issue"];
    let init_key = PublicKey::from_wire(text(&issue["init_key"])).unwrap();
    let mut session = PairingSession::issue(
        &PairIssue {
            service: "Front desk",
            origin: "https://desk.example.com",
            relay: "wss://relay.example.com",
            account: "account-0001",
            init_key: &init_key,
            lifetime_secs: 120,
        },
        &bytes(&issue["random_hex"]),
        issue["now"].as_u64().unwrap(),
    )
    .unwrap()
    .session;
    let reload = |s: &PairingSession| -> PairingSession {
        serde_json::from_str(&serde_json::to_string(s).unwrap()).unwrap()
    };
    assert_eq!(reload(&session), session);

    let claim = msg(&file["claims"][0]["claim"]);
    let now = file["claims"][0]["now"].as_u64().unwrap();
    session
        .claim(text(&issue["claim_token"]), &claim, now, |_| false)
        .unwrap();
    assert_eq!(reload(&session), session);

    let mut stored = serde_json::to_value(&session).unwrap();
    stored["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<PairingSession>(stored).is_err());
    assert!(serde_json::from_str::<PairingSession>("{}").is_err());
}
