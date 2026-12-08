//! Sign-in content version 2 through the WebAssembly interface (`handle`): `iat` on
//! `sign_in_content`, `now` on `verify_sign_in`, and the shared vectors, which must come out
//! exactly as they do in core.

use keystone_wasm::handle;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    serde_json::from_str(&handle(&v.to_string())).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/sign_in_v2.json")).unwrap()
}

#[test]
fn sign_in_v2_vectors() {
    let file = vectors();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 52);
    for case in cases {
        for (legacy, field) in [("accept", "valid"), ("reject", "valid_reject")] {
            let answer = call(json!({
                "op": "verify_sign_in", "signed": case["signed"], "legacy": legacy,
                "origin": case["expected_origin"], "challenge": case["expected_challenge"],
                "now": case["now"],
            }));
            assert_eq!(
                answer["ok"], case[field],
                "{} {legacy}: {answer}",
                case["name"]
            );
        }
    }
}

#[test]
fn sign_in_content_takes_iat_and_matches_the_vectors() {
    let file = vectors();
    let valid = &file["cases"][0];
    let answer = call(json!({
        "op": "sign_in_content", "origin": valid["expected_origin"],
        "challenge": valid["expected_challenge"], "iat": file["iat"],
    }));
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["content"], valid["signed"]["content"]);
}

#[test]
fn iat_and_now_are_required_whole_numbers() {
    let file = vectors();
    let valid = &file["cases"][0];
    let content = |iat: Option<Value>| {
        let mut c = json!({
            "op": "sign_in_content", "origin": valid["expected_origin"],
            "challenge": valid["expected_challenge"],
        });
        if let Some(iat) = iat {
            c["iat"] = iat;
        }
        call(c)
    };
    let verify = |now: Option<Value>| {
        let mut c = json!({
            "op": "verify_sign_in", "signed": valid["signed"],
            "origin": valid["expected_origin"], "challenge": valid["expected_challenge"],
        });
        if let Some(now) = now {
            c["now"] = now;
        }
        call(c)
    };
    assert_eq!(verify(Some(valid["now"].clone()))["ok"], true);
    let bad = [json!(null), json!("1800000000"), json!(-1), json!(1.5)];
    for answer in [content(None), verify(None)]
        .into_iter()
        .chain(bad.iter().map(|v| content(Some(v.clone()))))
        .chain(bad.iter().map(|v| verify(Some(v.clone()))))
    {
        assert_eq!(answer["ok"], false, "{answer}");
        assert!(
            answer["error"].as_str().unwrap().starts_with("bad call"),
            "{answer}"
        );
    }
}

#[test]
fn a_sign_in_answers_with_its_form() {
    let file = vectors();
    for case in file["cases"].as_array().unwrap() {
        let answer = call(json!({
            "op": "verify_sign_in", "signed": case["signed"],
            "origin": case["expected_origin"], "challenge": case["expected_challenge"],
            "now": case["now"],
        }));
        if answer["ok"] == true {
            let expected = if case["name"] == "v1_old_form" {
                "legacy"
            } else {
                "domain"
            };
            assert_eq!(answer["form"], expected, "{}", case["name"]);
        }
    }
}
