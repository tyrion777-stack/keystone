//! Pairing through the WebAssembly interface (`handle`): the shared vectors must come out
//! exactly as they do in core, and a whole pairing must run on these calls alone, with the
//! service storing nothing but the JSON it is handed.

use keystone_core::{Identity, SignatureKind, SignedMessage};
use keystone_wasm::handle;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    serde_json::from_str(&handle(&v.to_string())).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/pairing.json")).unwrap()
}

fn sign(identity: &Identity, kind: SignatureKind, content: &Value) -> Value {
    serde_json::to_value(identity.sign_as(kind, content.as_str().unwrap())).unwrap()
}

#[test]
fn request_vectors() {
    let file = vectors();
    for case in file["requests"].as_array().unwrap() {
        for legacy in ["accept", "reject"] {
            let answer = call(json!({
                "op": "verify_request", "signed": case["signed"], "now": case["now"],
                "legacy": legacy,
            }));
            assert_eq!(
                answer["ok"], case["valid"],
                "{} {legacy}: {answer}",
                case["name"]
            );
            if answer["ok"] != true {
                continue;
            }
            // A pair request has nothing to approve; every other request does.
            let pair = answer["request"]["purpose"] == "pair";
            assert_eq!(
                answer.get("approval_content").is_none(),
                pair,
                "{}",
                case["name"]
            );
            assert_eq!(answer["request"].get("pairing_id").is_some(), pair);
        }
    }
}

#[test]
fn issue_vector() {
    let file = vectors();
    let issue = &file["issue"];
    let ask = |random: &Value, lifetime: u64| {
        call(json!({
            "op": "pair_issue", "service": issue["service"], "origin": issue["origin"],
            "relay": issue["relay"], "account": issue["account"], "init_key": issue["init_key"],
            "lifetime_secs": lifetime, "random": random, "now": issue["now"],
        }))
    };
    let answer = ask(&issue["random_hex"], 120);
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["pairing_id"], issue["pairing_id"]);
    assert_eq!(answer["claim_token"], issue["claim_token"]);
    assert_eq!(answer["request"], issue["request_content"]);
    assert_eq!(answer["session"]["token_hash"], issue["token_hash"]);
    assert!(
        !answer["session"]
            .to_string()
            .contains(issue["claim_token"].as_str().unwrap())
    );

    // Exactly 48 random bytes: fewer is refused, and so is anything else.
    let random = issue["random_hex"].as_str().unwrap();
    for bad in [
        "",
        &random[..94],
        &random[..64],
        &format!("{random}00"),
        &random.to_uppercase(),
        &"zz".repeat(48),
    ] {
        let answer = ask(&json!(bad), 120);
        assert_eq!(answer["ok"], false, "{bad:?}");
        assert!(answer.get("session").is_none());
        assert!(answer.get("claim_token").is_none());
    }
    assert_eq!(ask(&issue["random_hex"], 121)["ok"], false);
    assert_eq!(ask(&issue["random_hex"], 0)["ok"], false);
}

#[test]
fn claim_vectors() {
    let file = vectors();
    for case in file["claim_contents"].as_array().unwrap() {
        let answer = call(json!({
            "op": "pair_content", "signed": file["request"], "now": file["now"],
            "pubkey": case["pubkey"], "nonce": case["nonce"], "ts": case["ts"],
        }));
        assert_eq!(answer["content"], case["content"], "{answer}");
    }
    let cases = file["claims"].as_array().unwrap();
    assert!(cases.len() >= 77);
    for case in cases {
        let answer = call(json!({
            "op": "verify_pair_claim", "claim": case["claim"], "signed": file["request"],
            "now": case["now"],
        }));
        assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
        if answer["ok"] != true {
            continue;
        }
        for field in ["new_key", "claim_hash", "fingerprint"] {
            assert_eq!(answer[field], case[field], "{}", case["name"]);
        }
        // The existing device is never handed the code.
        assert!(answer.get("code").is_none());
        let code = call(json!({ "op": "pair_code", "claim_hash": case["claim_hash"] }));
        assert_eq!(code["code"], case["code"], "{}", case["name"]);
    }
}

#[test]
fn claims_are_checked_against_a_checked_pair_request_only() {
    let file = vectors();
    let claim = &file["claims"][0]["claim"];
    let now = &file["claims"][0]["now"];
    // Every refused request, and the one good request that is not a pair request.
    for case in file["requests"].as_array().unwrap() {
        // (`pair_expired` is the good request seen too late; at this `now` it is in time.)
        let ordinary = case["name"] == "link_with_32_byte_nonce_and_reply";
        if (case["valid"] == true && !ordinary) || case["name"] == "pair_expired" {
            continue;
        }
        let answer = call(json!({
            "op": "verify_pair_claim", "claim": claim, "signed": case["signed"], "now": now,
        }));
        assert_eq!(answer["ok"], false, "{}", case["name"]);
        let answer = call(json!({
            "op": "pair_content", "signed": case["signed"], "now": now,
            "pubkey": claim["author"], "nonce": "a7".repeat(16), "ts": now,
        }));
        assert_eq!(answer["ok"], false, "{}", case["name"]);
    }
    // The claim's nonce is exactly 16 bytes from the caller.
    for nonce in ["", &"a7".repeat(15), &"a7".repeat(17), &"A7".repeat(16)] {
        let answer = call(json!({
            "op": "pair_content", "signed": file["request"], "now": now,
            "pubkey": claim["author"], "nonce": nonce, "ts": now,
        }));
        assert_eq!(answer["ok"], false, "{nonce:?}");
    }
}

#[test]
fn code_and_confirm_vectors() {
    let file = vectors();
    for case in file["codes"].as_array().unwrap() {
        let answer = call(json!({ "op": "pair_code", "claim_hash": case["claim_hash"] }));
        assert_eq!(answer["code"], case["code"]);
    }
    for case in file["bad_code_inputs"].as_array().unwrap() {
        let answer = call(json!({ "op": "pair_code", "claim_hash": case["claim_hash"] }));
        assert_eq!(answer["ok"], false, "{}", case["note"]);
    }
    let content = &file["confirm_content"];
    let answer = call(json!({
        "op": "pair_confirm_content", "pairing_id": content["pairing_id"],
        "claim_hash": content["claim_hash"],
    }));
    assert_eq!(answer["content"], content["content"]);
}

#[test]
fn seal_and_envelope_vectors() {
    let file = vectors();
    let esk = &file["keys"]["esk_x25519_private_hex"];
    for case in file["seals"].as_array().unwrap() {
        let ask = |random: &str| {
            call(json!({
                "op": "pair_seal", "claim": case["claim"], "epk": case["epk"],
                "pairing_id": case["pairing_id"], "random": random,
            }))
        };
        let random = case["random_hex"].as_str().unwrap();
        assert_eq!(ask(random)["envelope"], case["envelope"]);
        // Exactly 44 random bytes.
        for bad in ["", &random[..86], &format!("{random}00"), &"zz".repeat(44)] {
            assert_eq!(ask(bad)["ok"], false, "{bad:?}");
        }
    }
    let cases = file["envelopes"].as_array().unwrap();
    assert!(cases.len() >= 35);
    for case in cases {
        let answer = call(json!({
            "op": "pair_open", "envelope": case["envelope"], "esk": esk,
            "pairing_id": case["pairing_id"],
        }));
        assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
        if answer["ok"] == true {
            assert_eq!(answer["claim"], case["claim"], "{}", case["name"]);
        }
    }
    let good = &cases[0];
    for esk in ["", &"31".repeat(31), &"31".repeat(33)] {
        let answer = call(json!({
            "op": "pair_open", "envelope": good["envelope"], "esk": esk,
            "pairing_id": good["pairing_id"],
        }));
        assert_eq!(answer["ok"], false);
    }
}

/// A whole pairing on these calls alone. The service keeps only the session JSON it is handed.
#[test]
fn a_whole_pairing_and_its_refusals() {
    let file = vectors();
    let keys = &file["keys"];
    let seed = |name: &str| {
        Identity::from_private_key_hex(keys[format!("{name}_private_hex")].as_str().unwrap())
            .unwrap()
    };
    let (desk, existing, phone) = (
        seed("service_ed25519"),
        seed("init_ed25519"),
        seed("phone_ed25519"),
    );
    let now = file["now"].as_u64().unwrap();

    // The service opens the pairing and signs the request.
    let issued = call(json!({
        "op": "pair_issue", "service": "Front desk", "origin": "https://desk.example.com",
        "relay": "wss://relay.example.com", "account": "account-0001",
        "init_key": existing.public_key_hex(), "lifetime_secs": 120,
        "random": file["issue"]["random_hex"], "now": now,
    }));
    let request = sign(&desk, SignatureKind::Request, &issued["request"]);
    assert_eq!(request, file["request"]);
    let (id, token) = (&issued["pairing_id"], &issued["claim_token"]);
    let mut session = issued["session"].clone();

    // The new device claims and seals.
    let content = call(json!({
        "op": "pair_content", "signed": request, "now": now + 5,
        "pubkey": phone.public_key_hex(), "nonce": "a7".repeat(16), "ts": now + 5,
    }));
    let claim = sign(&phone, SignatureKind::Pair, &content["content"]);
    let code = call(json!({ "op": "pair_code", "claim_hash": claim["content_hash"] }));
    let sealed = call(json!({
        "op": "pair_seal", "claim": claim, "epk": keys["epk_hex"], "pairing_id": id,
        "random": "51".repeat(44),
    }));

    // The existing device opens and checks.
    let opened = call(json!({
        "op": "pair_open", "envelope": sealed["envelope"],
        "esk": keys["esk_x25519_private_hex"], "pairing_id": id,
    }));
    assert_eq!(opened["claim"], claim);
    let checked = call(json!({
        "op": "verify_pair_claim", "claim": opened["claim"], "signed": request, "now": now + 6,
    }));
    assert_eq!(checked["new_key"], phone.public_key_hex());

    // A wrong token: the call ran, was not accepted, and the session it hands back has
    // counted the failure.
    let refused = call(json!({
        "op": "pair_claim", "session": session, "claim_token": "00".repeat(32),
        "claim": claim, "key_registered": false, "now": now + 6,
    }));
    assert_eq!(refused["ok"], true);
    assert_eq!(refused["accepted"], false);
    assert_eq!(refused["refusal"], "bad_token");
    assert!(refused.get("new_key").is_none());
    assert_eq!(refused["session"]["fails"], 1);
    session = refused["session"].clone();

    // A key that already belongs to an account.
    let refused = call(json!({
        "op": "pair_claim", "session": session, "claim_token": token,
        "claim": claim, "key_registered": true, "now": now + 6,
    }));
    assert_eq!(refused["accepted"], false);
    assert_eq!(refused["refusal"], "key_registered");
    assert_eq!(refused["session"]["state"]["state"], "issued");

    // `key_registered` must be said: there is no default.
    let unsaid = call(json!({
        "op": "pair_claim", "session": session, "claim_token": token,
        "claim": claim, "now": now + 6,
    }));
    assert_eq!(unsaid["ok"], false);

    let claimed = call(json!({
        "op": "pair_claim", "session": session, "claim_token": token,
        "claim": claim, "key_registered": false, "now": now + 6,
    }));
    assert_eq!(claimed["accepted"], true, "{claimed}");
    assert_eq!(claimed["new_key"], phone.public_key_hex());
    assert_eq!(claimed["fingerprint"], checked["fingerprint"]);
    assert_eq!(claimed["session"]["state"]["state"], "pending");
    session = claimed["session"].clone();

    // A second claim is a conflict and leaves the session as it was.
    let second = call(json!({
        "op": "pair_claim", "session": session, "claim_token": token,
        "claim": claim, "key_registered": false, "now": now + 7,
    }));
    assert_eq!(second["refusal"], "conflict");
    assert_eq!(second["session"], session);

    // The existing device signs the confirmation; the person types the code.
    let confirm_content = call(json!({
        "op": "pair_confirm_content", "pairing_id": id, "claim_hash": claimed["claim_hash"],
    }));
    let confirm_sig = sign(&existing, SignatureKind::Pair, &confirm_content["content"]);
    let confirm = |session: &Value, code: &Value, sig: &Value| {
        call(json!({
            "op": "pair_confirm", "session": session, "claim_token": token, "code": code,
            "confirm_sig": sig, "now": now + 20,
        }))
    };
    let wrong = confirm(&session, &json!("not it"), &confirm_sig);
    assert_eq!(wrong["accepted"], false);
    assert_eq!(wrong["refusal"], "wrong_code");
    assert!(wrong.get("new_key").is_none());
    assert_eq!(wrong["session"]["fails"], 2);
    session = wrong["session"].clone();

    // The third failure ends the session: it is handed back as null.
    let by_phone = sign(&phone, SignatureKind::Pair, &confirm_content["content"]);
    let burned = confirm(&session, &code["code"], &by_phone);
    assert_eq!(burned["refusal"], "bad_confirm");
    assert_eq!(burned["session"], Value::Null);

    // From the session as it stood before that, the real confirmation adds the device.
    let done = confirm(&session, &code["code"], &confirm_sig);
    assert_eq!(done["accepted"], true, "{done}");
    assert_eq!(done["session"], Value::Null);
    assert_eq!(done["new_key"], phone.public_key_hex());
    assert_eq!(
        done["event"],
        json!({
            "account": "account-0001", "fingerprint": checked["fingerprint"],
            "at": now + 20, "origin": "https://desk.example.com",
        })
    );

    // A session that is not one is a bad call, not a crash.
    for bad in [
        json!(null),
        json!({}),
        json!("x"),
        json!({ "pairing_id": 1 }),
    ] {
        let answer = confirm(&bad, &code["code"], &confirm_sig);
        assert_eq!(answer["ok"], false);
    }
    let _: SignedMessage = serde_json::from_value(claim).unwrap();
}

#[test]
fn bad_pair_calls_are_error_answers() {
    for input in [
        r#"{"op":"pair_code"}"#,
        r#"{"op":"pair_code","claim_hash":1}"#,
        r#"{"op":"pair_code","claim_hash":"ab","extra":1}"#,
        r#"{"op":"pair_open","envelope":{},"esk":"","pairing_id":""}"#,
        r#"{"op":"pair_seal","claim":null,"epk":"","pairing_id":"","random":""}"#,
        r#"{"op":"pair_issue"}"#,
        r#"{"op":"pair_claim","pairingId":"ab","pubkey":"cd","signature":"ef"}"#,
        r#"{"op":"pair_confirm","session":null}"#,
        r#"{"op":"pair_cancel"}"#,
    ] {
        let answer: Value = serde_json::from_str(&handle(input)).unwrap();
        assert_eq!(answer["ok"], false, "{input}");
        assert!(answer["error"].is_string(), "{input}");
    }
}
