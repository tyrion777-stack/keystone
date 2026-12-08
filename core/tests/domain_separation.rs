//! Domain separation: a signature made for one kind of message verifies as that kind and no
//! other. Checked against vectors signed in Python (`test-vectors/tools/`), independently of
//! this crate, and against signatures made here.

use keystone_core::follow::{FollowStore, create_follow};
use keystone_core::{
    Identity, KeystoneError, Legacy, Purpose, ServiceRequest, SignatureForm, SignatureKind,
    SignedMessage, create_revocation, passkey_challenge, sign_in_content, signing_preimage,
    verify_approval, verify_revocation, verify_sign_in,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::Value;

const NOW: u64 = 1_800_000_000;
const ORIGIN: &str = "https://desk.example.com";
const BOTH: [Legacy; 2] = [Legacy::Accept, Legacy::Reject];

fn vectors(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn domain_vectors() -> Value {
    vectors(include_str!("../../test-vectors/domain_separation.json"))
}

fn msg(v: &Value) -> SignedMessage {
    serde_json::from_value(v.clone()).unwrap()
}

fn legacy_name(legacy: Legacy) -> &'static str {
    match legacy {
        Legacy::Accept => "accept",
        Legacy::Reject => "reject",
    }
}

/// Test-only P-256 signer over arbitrary bytes. Real P-256 keys sign in phone hardware.
fn p256_message(key: &SigningKey, content: &str, signed_bytes: &[u8]) -> SignedMessage {
    let sig: Signature = key.sign(signed_bytes);
    let sig = sig.normalize_s().unwrap_or(sig);
    let point = key.verifying_key().to_encoded_point(true);
    SignedMessage {
        author: format!("p256:{}", hex::encode(point.as_bytes())),
        content: content.to_string(),
        content_hash: blake3::hash(content.as_bytes()).to_hex().to_string(),
        signature: hex::encode(sig.to_bytes()),
    }
}

fn request() -> ServiceRequest {
    ServiceRequest::new("Front desk", ORIGIN, Purpose::CheckIn, None, NOW, 120).unwrap()
}

#[test]
fn kinds_are_the_closed_list_in_the_vectors() {
    let file = domain_vectors();
    let names: Vec<&str> = SignatureKind::ALL.iter().map(|k| k.as_str()).collect();
    let expected: Vec<&str> = file["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap())
        .collect();
    assert_eq!(names, expected);
    for kind in SignatureKind::ALL {
        let name = kind.as_str();
        assert!(name.starts_with(|c: char| c.is_ascii_lowercase()), "{name}");
        assert!(
            name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
            "{name}"
        );
        assert_eq!(SignatureKind::from_name(name), Some(kind));
    }
    for bad in ["", "generic", "SIGNIN", "signin ", "sign-in", "signin\0"] {
        assert_eq!(SignatureKind::from_name(bad), None, "{bad:?}");
    }
}

#[test]
fn preimage_matches_vectors() {
    let file = domain_vectors();
    let cases = file["preimages"].as_array().unwrap();
    assert!(cases.len() >= 11);
    for case in cases {
        let kind = SignatureKind::from_name(case["kind"].as_str().unwrap()).unwrap();
        let content = case["content"].as_str().unwrap();
        assert_eq!(
            hex::encode(signing_preimage(kind, content)),
            case["preimage_hex"].as_str().unwrap(),
            "{kind} {content:?}"
        );
        assert_eq!(
            hex::encode(passkey_challenge(kind, content)),
            case["passkey_challenge_hex"].as_str().unwrap(),
            "{kind} {content:?}"
        );
    }
    // Spelled out once, so the rule is readable here and not only in the generator.
    let hash = blake3::hash(b"x").to_hex().to_string();
    let mut expected = b"keystone/v1/file-offer\0".to_vec();
    expected.extend_from_slice(hash.as_bytes());
    assert_eq!(signing_preimage(SignatureKind::FileOffer, "x"), expected);
}

#[test]
fn vector_messages_verify_as_their_own_kind_only() {
    let file = domain_vectors();
    let messages = file["messages"].as_array().unwrap();
    assert!(messages.len() >= 43);
    let mut checked = 0;
    for case in messages {
        let name = case["name"].as_str().unwrap();
        let message = msg(&case["message"]);
        for legacy in BOTH {
            let valid_as: Vec<&str> = case["valid_as"][legacy_name(legacy)]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k.as_str().unwrap())
                .collect();
            for kind in SignatureKind::ALL {
                let result = message.verify_as(kind, legacy);
                assert_eq!(
                    result.is_ok(),
                    valid_as.contains(&kind.as_str()),
                    "{name} as {kind} with {legacy:?}: {result:?}"
                );
                if let Ok(form) = result {
                    let expected = if case["signed_as"] == "legacy" {
                        SignatureForm::Legacy
                    } else {
                        SignatureForm::Domain
                    };
                    assert_eq!(form, expected, "{name} as {kind}");
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, messages.len() * 16);
}

#[test]
fn ed25519_signer_matches_the_vectors_byte_for_byte() {
    let file = domain_vectors();
    let id = Identity::from_private_key_hex(file["keys"]["ed25519_private_hex"].as_str().unwrap())
        .unwrap();
    let mut matched = 0;
    for case in file["messages"].as_array().unwrap() {
        if case["alg"] != "ed25519" {
            continue;
        }
        let expected = msg(&case["message"]);
        let Some(kind) = case["signed_as"]
            .as_str()
            .and_then(SignatureKind::from_name)
        else {
            continue;
        };
        let made = id.sign_as(kind, &expected.content);
        assert_eq!(made.author, expected.author);
        assert_eq!(made.content_hash, expected.content_hash);
        assert_eq!(made.signature, expected.signature, "{kind}");
        matched += 1;
    }
    assert_eq!(matched, 8);
}

/// 8 kinds signed × 8 kinds verified × {Ed25519, P-256} × {Accept, Reject}: valid only where
/// the two kinds are the same.
#[test]
fn cross_kind_matrix() {
    let id = Identity::generate();
    let p256 = SigningKey::random(&mut rand::rngs::OsRng);
    let content = "front desk check-in: ticket 0002";
    let mut checked = 0;
    for signed_as in SignatureKind::ALL {
        let messages = [
            id.sign_as(signed_as, content),
            p256_message(&p256, content, &signing_preimage(signed_as, content)),
        ];
        for message in &messages {
            for verified_as in SignatureKind::ALL {
                for legacy in BOTH {
                    let result = message.verify_as(verified_as, legacy);
                    if signed_as == verified_as {
                        assert_eq!(result.unwrap(), SignatureForm::Domain);
                    } else {
                        assert!(
                            matches!(result, Err(KeystoneError::InvalidSignature)),
                            "{signed_as} as {verified_as} with {legacy:?} by {}",
                            message.author
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 8 * 8 * 2 * 2);
}

#[test]
fn legacy_signature_needs_accept() {
    let id = Identity::generate();
    let p256 = SigningKey::random(&mut rand::rngs::OsRng);
    let content = "front desk check-in: ticket 0003";
    let hash_hex = blake3::hash(content.as_bytes()).to_hex().to_string();
    #[allow(deprecated)]
    let old = [
        id.sign(content),
        p256_message(&p256, content, hash_hex.as_bytes()),
    ];
    for message in &old {
        for kind in SignatureKind::ALL {
            assert_eq!(
                message.verify_as(kind, Legacy::Accept).unwrap(),
                SignatureForm::Legacy
            );
            assert!(matches!(
                message.verify_as(kind, Legacy::Reject),
                Err(KeystoneError::InvalidSignature)
            ));
        }
    }

    // The same through each verifier that names a kind.
    let challenge = "ab".repeat(32);
    // Version 1 content: the only sign-in that was ever signed in the old form.
    let v1 = format!(
        r#"{{"kind":"keystone.signin","v":1,"origin":"{ORIGIN}","challenge":"{challenge}"}}"#
    );
    #[allow(deprecated)]
    let sign_in = id.sign(&v1);
    assert!(verify_sign_in(&sign_in, ORIGIN, &challenge, NOW, Legacy::Accept).is_ok());
    assert!(verify_sign_in(&sign_in, ORIGIN, &challenge, NOW, Legacy::Reject).is_err());

    #[allow(deprecated)]
    let issued = id.sign(&serde_json::to_string(&request()).unwrap());
    assert!(ServiceRequest::verify(&issued, NOW, Legacy::Accept).is_ok());
    assert!(ServiceRequest::verify(&issued, NOW, Legacy::Reject).is_err());
}

#[test]
#[allow(deprecated)]
fn domain_signature_fails_legacy_verify() {
    let id = Identity::generate();
    for kind in SignatureKind::ALL {
        assert!(matches!(
            id.sign_as(kind, "front desk check-in").verify(),
            Err(KeystoneError::InvalidSignature)
        ));
    }
    // And verify() itself is unchanged: the old form, and only the old form.
    assert!(id.sign("front desk check-in").verify().is_ok());
}

#[test]
#[allow(deprecated)]
fn old_signer_still_makes_the_bytes_it_always_made() {
    let file = vectors(include_str!("../../test-vectors/signed_message.json"));
    let id = Identity::from_private_key_hex(file["keys"]["ed25519_private_hex"].as_str().unwrap())
        .unwrap();
    let legacy = &file["cases"][0];
    assert_eq!(legacy["name"], "ed25519_legacy");
    let made = id.sign(legacy["message"]["content"].as_str().unwrap());
    assert_eq!(made.signature, legacy["message"]["signature"]);
    assert_eq!(made.content_hash, legacy["message"]["content_hash"]);
}

#[test]
fn approval_signed_under_another_kind_is_rejected() {
    let desk = Identity::generate();
    let person = Identity::generate();
    let issued = request().sign(&desk).unwrap();
    let seen = ServiceRequest::verify(&issued, NOW, Legacy::Reject).unwrap();
    let content = seen.approval_content().unwrap();
    for kind in SignatureKind::ALL {
        let approval = person.sign_as(kind, &content);
        for legacy in BOTH {
            let result = verify_approval(&approval, &issued, NOW, legacy);
            assert_eq!(
                result.is_ok(),
                kind == SignatureKind::Approval,
                "{kind} {legacy:?}: {result:?}"
            );
        }
    }
    // A request is not taken under another kind either, nor is a sign-in.
    let request_text = serde_json::to_string(&request()).unwrap();
    let challenge = "ab".repeat(32);
    let sign_in_text = sign_in_content(ORIGIN, &challenge, NOW).unwrap();
    for kind in SignatureKind::ALL {
        for legacy in BOTH {
            assert_eq!(
                ServiceRequest::verify(&desk.sign_as(kind, &request_text), NOW, legacy).is_ok(),
                kind == SignatureKind::Request,
                "request signed as {kind}"
            );
            let signed = person.sign_as(kind, &sign_in_text);
            assert_eq!(
                verify_sign_in(&signed, ORIGIN, &challenge, NOW, legacy).is_ok(),
                kind == SignatureKind::SignIn,
                "sign-in signed as {kind}"
            );
        }
    }
}

#[test]
fn follow_signed_as_revocation_is_rejected() {
    let id = Identity::generate();
    let other = Identity::generate();
    let follow = create_follow(&id, &other.public_key_hex());
    for legacy in BOTH {
        assert!(matches!(
            verify_revocation(&follow, legacy),
            Err(KeystoneError::InvalidSignature)
        ));
        assert!(FollowStore::new().add(follow.clone(), legacy).is_ok());
    }
    // Even a well-formed revocation text is refused under a follow's signature.
    let text = create_revocation(&id, "lost phone").content;
    let as_follow = id.sign_as(SignatureKind::Follow, &text);
    for legacy in BOTH {
        assert!(verify_revocation(&as_follow, legacy).is_err());
    }
}

#[test]
fn revocation_signed_as_follow_is_rejected() {
    let id = Identity::generate();
    let revocation = create_revocation(&id, "lost phone");
    for legacy in BOTH {
        let mut store = FollowStore::new();
        assert!(matches!(
            store.add(revocation.clone(), legacy),
            Err(KeystoneError::InvalidSignature)
        ));
        assert!(store.is_empty());
        let payload = verify_revocation(&revocation, legacy).unwrap();
        assert_eq!(payload.revoked_key, id.public_key_hex());
    }
}

#[test]
fn old_form_follows_and_revocations_need_accept() {
    let id = Identity::generate();
    #[allow(deprecated)]
    let old_revocation = id.sign(&create_revocation(&id, "lost phone").content);
    assert!(verify_revocation(&old_revocation, Legacy::Accept).is_ok());
    assert!(verify_revocation(&old_revocation, Legacy::Reject).is_err());

    #[allow(deprecated)]
    let old_follow = id.sign(&create_follow(&id, &id.public_key_hex()).content);
    assert!(
        FollowStore::new()
            .add(old_follow.clone(), Legacy::Accept)
            .is_ok()
    );
    assert!(FollowStore::new().add(old_follow, Legacy::Reject).is_err());
}

#[test]
fn a_key_can_only_revoke_itself() {
    let id = Identity::generate();
    let other = Identity::generate();
    // Signed as a revocation by one key, naming another.
    let text = create_revocation(&other, "not mine to revoke").content;
    let forged = id.sign_as(SignatureKind::Revocation, &text);
    for legacy in BOTH {
        assert!(verify_revocation(&forged, legacy).is_err());
    }
    for text in ["", "{}", "null", &"x".repeat(5000)] {
        let record = id.sign_as(SignatureKind::Revocation, text);
        assert!(
            verify_revocation(&record, Legacy::Accept).is_err(),
            "{text:.20}"
        );
    }
}

#[test]
fn passkey_challenge_is_domain_separated() {
    let issued = request().sign(&Identity::generate()).unwrap();
    let seen = ServiceRequest::verify(&issued, NOW, Legacy::Reject).unwrap();
    let challenge = seen.passkey_challenge().unwrap();
    let content = seen.approval_content().unwrap();

    assert_eq!(challenge.len(), 32);
    assert_eq!(
        challenge,
        passkey_challenge(SignatureKind::Approval, &content)
    );
    let preimage = signing_preimage(SignatureKind::Approval, &content);
    assert_eq!(challenge, blake3::hash(&preimage).as_bytes());

    // No longer the bare request hash, which said nothing of what the passkey was approving.
    assert_ne!(
        challenge,
        blake3::hash(issued.content.as_bytes()).as_bytes()
    );
    // And different for every kind.
    for kind in SignatureKind::ALL {
        assert_eq!(
            challenge == passkey_challenge(kind, &content),
            kind == SignatureKind::Approval,
            "{kind}"
        );
    }
}

#[test]
fn old_vector_files_pass_with_accept_and_fail_with_reject() {
    let file = vectors(include_str!("../../test-vectors/signed_message.json"));
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let message = msg(&case["message"]);
        let valid = case["valid"].as_bool().unwrap();
        #[allow(deprecated)]
        let unchanged = message.verify().is_ok();
        assert_eq!(unchanged, valid, "{name} with verify()");
        for kind in SignatureKind::ALL {
            let result = message.verify_as(kind, Legacy::Accept);
            assert_eq!(result.is_ok(), valid, "{name} as {kind}: {result:?}");
            assert!(message.verify_as(kind, Legacy::Reject).is_err(), "{name}");
        }
    }

    let file = vectors(include_str!("../../test-vectors/sign_in.json"));
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let signed = msg(&case["signed"]);
        let origin = case["expected_origin"].as_str().unwrap();
        let challenge = case["expected_challenge"].as_str().unwrap();
        assert_eq!(
            verify_sign_in(&signed, origin, challenge, NOW, Legacy::Accept).is_ok(),
            case["valid"].as_bool().unwrap(),
            "{name}"
        );
        assert!(
            verify_sign_in(&signed, origin, challenge, NOW, Legacy::Reject).is_err(),
            "{name}"
        );
    }

    let file = vectors(include_str!("../../test-vectors/service_request.json"));
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let now = case["now"].as_u64().unwrap();
        let valid = case["valid"].as_bool().unwrap();
        for (legacy, expected) in [(Legacy::Accept, valid), (Legacy::Reject, false)] {
            let ok = if case["kind"] == "request" {
                ServiceRequest::verify(&msg(&case["signed"]), now, legacy).is_ok()
            } else {
                verify_approval(&msg(&case["approval"]), &msg(&case["issued"]), now, legacy).is_ok()
            };
            assert_eq!(ok, expected, "{name} with {legacy:?}");
        }
    }
}

#[test]
fn sign_in_domain_vectors() {
    let file = vectors(include_str!("../../test-vectors/sign_in_domain.json"));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 22);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        // Every case in this file is version 1 content, which has no time. Since version 2 it
        // is taken only under Accept, so `valid_reject`, which the file still carries, no
        // longer describes Reject: nothing here passes it. What Reject takes is in
        // sign_in_v2.json.
        assert!(
            case["signed"]["content"]
                .as_str()
                .is_some_and(|c| !c.contains("\"iat\""))
        );
        let valid = case["valid"].as_bool().unwrap();
        for (legacy, expected) in [(Legacy::Accept, valid), (Legacy::Reject, false)] {
            let result = verify_sign_in(
                &msg(&case["signed"]),
                case["expected_origin"].as_str().unwrap(),
                case["expected_challenge"].as_str().unwrap(),
                NOW,
                legacy,
            );
            assert_eq!(
                result.is_ok(),
                expected,
                "{name} with {legacy:?}: {result:?}"
            );
        }
    }
    // The content is the same text as before; only what is signed around it changed.
    let old = vectors(include_str!("../../test-vectors/sign_in.json"));
    assert_eq!(
        cases[0]["signed"]["content"],
        old["cases"][0]["signed"]["content"]
    );
}

#[test]
fn service_request_domain_vectors() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_domain.json"
    ));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 46);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let now = case["now"].as_u64().unwrap();
        for (legacy, field) in [(Legacy::Accept, "valid"), (Legacy::Reject, "valid_reject")] {
            let expected = case[field].as_bool().unwrap();
            if case["kind"] == "request" {
                let result = ServiceRequest::verify(&msg(&case["signed"]), now, legacy);
                assert_eq!(result.is_ok(), expected, "{name} {legacy:?}: {result:?}");
            } else {
                let result =
                    verify_approval(&msg(&case["approval"]), &msg(&case["issued"]), now, legacy);
                assert_eq!(result.is_ok(), expected, "{name} {legacy:?}: {result:?}");
                if let (Ok(ok), Some(person)) = (result, case["person"].as_str()) {
                    assert_eq!(ok.person.to_wire(), person, "{name}");
                }
            }
        }
    }
}
