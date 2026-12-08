//! Domain separation through the WebAssembly interface (`handle`): the `legacy` argument, the
//! `form` field, and the shared vectors, which must come out exactly as they do in core.

use keystone_wasm::handle;
use serde_json::{Value, json};

fn call(v: Value) -> Value {
    serde_json::from_str(&handle(&v.to_string())).unwrap()
}

fn vectors(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

const SETTINGS: [(&str, &str); 2] = [("accept", "valid"), ("reject", "valid_reject")];
/// Version 1 sign-ins carry no time: any clock does.
const NOW: u64 = 1_800_000_000;

#[test]
fn messages_verify_as_their_own_kind_only() {
    let file = vectors(include_str!("../../test-vectors/domain_separation.json"));
    let kinds = file["kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), 8);
    let messages = file["messages"].as_array().unwrap();
    assert!(messages.len() >= 43);
    for case in messages {
        for legacy in ["accept", "reject"] {
            let valid_as = case["valid_as"][legacy].as_array().unwrap();
            for kind in kinds {
                let answer = call(json!({
                    "op": "verify_as", "signed": case["message"], "kind": kind, "legacy": legacy,
                }));
                assert_eq!(
                    answer["ok"],
                    valid_as.contains(kind),
                    "{} as {kind} with {legacy}: {answer}",
                    case["name"]
                );
                if answer["ok"] == true {
                    let expected = if case["signed_as"] == "legacy" {
                        "legacy"
                    } else {
                        "domain"
                    };
                    assert_eq!(answer["form"], expected, "{}", case["name"]);
                }
            }
        }
    }
}

#[test]
fn sign_in_domain_vectors() {
    let file = vectors(include_str!("../../test-vectors/sign_in_domain.json"));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 22);
    for case in cases {
        // Every case in this file is version 1 content, which has no time. Since version 2 it
        // is taken only with "accept", so `valid_reject` no longer describes "reject": nothing
        // here passes it. What "reject" takes is in sign_in_v2.json.
        for (legacy, expected) in [("accept", &case["valid"]), ("reject", &json!(false))] {
            let answer = call(json!({
                "op": "verify_sign_in", "signed": case["signed"], "legacy": legacy,
                "origin": case["expected_origin"], "challenge": case["expected_challenge"],
                "now": NOW,
            }));
            assert_eq!(
                &answer["ok"], expected,
                "{} {legacy}: {answer}",
                case["name"]
            );
        }
    }
}

#[test]
fn service_request_domain_vectors() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_domain.json"
    ));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 46);
    for case in cases {
        for (legacy, field) in SETTINGS {
            let answer = match case["kind"].as_str().unwrap() {
                "request" => call(json!({
                    "op": "verify_request", "signed": case["signed"], "now": case["now"],
                    "legacy": legacy,
                })),
                _ => call(json!({
                    "op": "verify_approval", "approval": case["approval"],
                    "issued": case["issued"], "now": case["now"], "legacy": legacy,
                })),
            };
            assert_eq!(
                answer["ok"], case[field],
                "{} {legacy}: {answer}",
                case["name"]
            );
        }
    }
}

#[test]
fn legacy_defaults_to_accept_and_reject_refuses_the_old_form() {
    let old = vectors(include_str!("../../test-vectors/sign_in.json"));
    let case = &old["cases"][0];
    let ask = |legacy: Option<&str>| {
        let mut c = json!({
            "op": "verify_sign_in", "signed": case["signed"],
            "origin": case["expected_origin"], "challenge": case["expected_challenge"],
            "now": NOW,
        });
        if let Some(l) = legacy {
            c["legacy"] = json!(l);
        }
        call(c)
    };
    for answer in [ask(None), ask(Some("accept"))] {
        assert_eq!(answer["ok"], true, "{answer}");
        assert_eq!(answer["form"], "legacy");
    }
    let refused = ask(Some("reject"));
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["error"], "Invalid signature");

    // Every old vector that passed still passes by default; none passes with reject.
    let requests = vectors(include_str!("../../test-vectors/service_request.json"));
    for case in requests["cases"].as_array().unwrap() {
        let ask = |legacy: &str| {
            if case["kind"] == "request" {
                call(json!({"op": "verify_request", "signed": case["signed"],
                            "now": case["now"], "legacy": legacy}))
            } else {
                call(
                    json!({"op": "verify_approval", "approval": case["approval"],
                            "issued": case["issued"], "now": case["now"], "legacy": legacy}),
                )
            }
        };
        assert_eq!(ask("accept")["ok"], case["valid"], "{}", case["name"]);
        assert_eq!(ask("reject")["ok"], false, "{}", case["name"]);
    }
}

#[test]
fn answers_say_which_form_was_checked() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_domain.json"
    ));
    let find = |name: &str| {
        file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone()
    };
    let verify_request = |name: &str| {
        let c = find(name);
        call(json!({"op": "verify_request", "signed": c["signed"], "now": c["now"]}))
    };
    assert_eq!(verify_request("valid_check_in")["form"], "domain");
    assert_eq!(verify_request("request_legacy_form")["form"], "legacy");

    let verify_approval = |name: &str| {
        let c = find(name);
        call(json!({"op": "verify_approval", "approval": c["approval"],
                    "issued": c["issued"], "now": c["now"]}))
    };
    let new = verify_approval("approval_valid");
    assert_eq!(
        (&new["form"], &new["request_form"]),
        (&json!("domain"), &json!("domain"))
    );
    let old = verify_approval("approval_legacy_form");
    assert_eq!(
        (&old["form"], &old["request_form"]),
        (&json!("legacy"), &json!("domain"))
    );
    let mixed = verify_approval("approval_for_legacy_request");
    assert_eq!(
        (&mixed["form"], &mixed["request_form"]),
        (&json!("domain"), &json!("legacy"))
    );

    let sign_in = vectors(include_str!("../../test-vectors/sign_in_v2.json"));
    let c = &sign_in["cases"][0];
    let answer = call(json!({
        "op": "verify_sign_in", "signed": c["signed"], "legacy": "reject",
        "origin": c["expected_origin"], "challenge": c["expected_challenge"],
        "now": c["now"],
    }));
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["form"], "domain");
}

#[test]
fn unknown_legacy_values_and_kinds_are_error_answers() {
    let file = vectors(include_str!("../../test-vectors/domain_separation.json"));
    let signed = &file["messages"][0]["message"];
    for legacy in [
        json!("maybe"),
        json!("ACCEPT"),
        json!(""),
        json!(true),
        json!(null),
        json!(1),
    ] {
        let answer = call(json!({
            "op": "verify_as", "signed": signed, "kind": "signin", "legacy": legacy,
        }));
        assert_eq!(answer["ok"], false, "{legacy}");
        assert!(answer["error"].is_string(), "{legacy}");
        let answer = call(json!({
            "op": "verify_request", "signed": signed, "now": 1, "legacy": legacy,
        }));
        assert_eq!(answer["ok"], false, "{legacy}");
        assert!(
            answer["error"].as_str().unwrap().starts_with("bad call"),
            "{legacy}: {answer}"
        );
    }
    for kind in [
        json!("generic"),
        json!("SIGNIN"),
        json!(""),
        json!("signin\u{0}"),
        json!(7),
    ] {
        let answer = call(json!({"op": "verify_as", "signed": signed, "kind": kind}));
        assert_eq!(answer["ok"], false, "{kind}");
        assert!(answer["error"].is_string(), "{kind}");
    }
    // The same message, asked properly.
    let answer = call(json!({"op": "verify_as", "signed": signed, "kind": "signin"}));
    assert_eq!(answer, json!({"ok": true, "form": "domain"}));
}
