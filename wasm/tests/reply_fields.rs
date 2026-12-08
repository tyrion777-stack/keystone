//! Reply fields and key fingerprints through the WebAssembly interface (`handle`): the shared
//! vectors must come out exactly as they do in core, and what `verify_request` hands on is the
//! relay and channel the service signed, or neither.

use keystone_wasm::handle;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    serde_json::from_str(&handle(&v.to_string())).unwrap()
}

fn vectors(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

const SETTINGS: [(&str, &str); 2] = [("accept", "valid"), ("reject", "valid_reject")];

#[test]
fn reply_vectors() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_reply.json"
    ));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 73);
    for case in cases {
        for (legacy, field) in SETTINGS {
            let answer = call(json!({
                "op": "verify_request", "signed": case["signed"], "now": case["now"],
                "legacy": legacy,
            }));
            assert_eq!(
                answer["ok"], case[field],
                "{} with {legacy}: {answer}",
                case["name"]
            );
            if answer["ok"] != true {
                // A refused request hands nothing on.
                assert!(answer.get("request").is_none(), "{}", case["name"]);
                continue;
            }
            let request = answer["request"].as_object().unwrap();
            let reply = &case["reply"];
            assert_eq!(request.get("relay"), reply.get("relay"), "{}", case["name"]);
            assert_eq!(
                request.get("channel"),
                reply.get("channel"),
                "{}",
                case["name"]
            );
        }
    }
}

/// A request from before the fields existed comes back with no `relay` or `channel` key at
/// all: not null, not an empty string.
#[test]
fn old_requests_come_back_with_no_reply_keys() {
    let mut checked = 0;
    for text in [
        include_str!("../../test-vectors/service_request.json"),
        include_str!("../../test-vectors/service_request_domain.json"),
    ] {
        for case in vectors(text)["cases"].as_array().unwrap() {
            if case["kind"] != "request" {
                continue;
            }
            let answer = call(json!({
                "op": "verify_request", "signed": case["signed"], "now": case["now"],
            }));
            assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
            if answer["ok"] == true {
                let request = answer["request"].as_object().unwrap();
                assert!(!request.contains_key("relay"), "{}", case["name"]);
                assert!(!request.contains_key("channel"), "{}", case["name"]);
                checked += 1;
            }
        }
    }
    assert!(checked >= 17, "{checked}");
}

#[test]
fn key_fingerprint_vectors() {
    let file = vectors(include_str!("../../test-vectors/key_fingerprint.json"));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let answer = call(json!({ "op": "key_fingerprint", "key": case["key"] }));
        assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
        if case["valid"] == true {
            assert_eq!(
                answer["fingerprint"], case["fingerprint"],
                "{}",
                case["name"]
            );
        } else {
            assert!(answer.get("fingerprint").is_none(), "{}", case["name"]);
            assert!(answer["error"].is_string(), "{}", case["name"]);
        }
    }
}

#[test]
fn bad_key_fingerprint_calls_are_error_answers() {
    for input in [
        r#"{"op":"key_fingerprint"}"#,
        r#"{"op":"key_fingerprint","key":null}"#,
        r#"{"op":"key_fingerprint","key":1}"#,
        r#"{"op":"key_fingerprint","key":["00"]}"#,
        r#"{"op":"key_fingerprint","key":""}"#,
        r#"{"op":"key_fingerprint","key":"00","extra":1}"#,
        r#"{"op":"key_fingerprint","key":"00","legacy":"accept"}"#,
    ] {
        let answer: Value = serde_json::from_str(&handle(input)).unwrap();
        assert_eq!(answer["ok"], false, "{input}");
        assert!(answer["error"].is_string(), "{input}");
    }
    let long = "0".repeat(1_000_000);
    assert_eq!(
        call(json!({ "op": "key_fingerprint", "key": long }))["ok"],
        false
    );
}
