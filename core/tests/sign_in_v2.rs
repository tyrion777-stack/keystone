//! Sign-in content version 2: it carries `iat`, the time it was signed, and a service refuses
//! one that is too old or dated too far ahead. Version 1, which has no time, is taken only
//! where the old form is still accepted.

use keystone_core::{
    Identity, Legacy, SIGN_IN_MAX_AGE_SECS, SIGN_IN_MAX_SKEW_SECS, SignatureKind, SignedMessage,
    sign_in_content, verify_sign_in,
};
use serde_json::Value;

const ORIGIN: &str = "https://desk.example.com";
const NOW: u64 = 1_800_000_000;
const BOTH: [Legacy; 2] = [Legacy::Accept, Legacy::Reject];

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../test-vectors/sign_in_v2.json")).unwrap()
}

fn challenge() -> String {
    "ab".repeat(32)
}

/// Version 1 content, as written before `iat` existed.
fn v1_content(origin: &str, challenge: &str) -> String {
    format!(r#"{{"kind":"keystone.signin","v":1,"origin":"{origin}","challenge":"{challenge}"}}"#)
}

#[test]
fn the_window_is_five_minutes_back_and_one_minute_ahead() {
    assert_eq!(SIGN_IN_MAX_AGE_SECS, 300);
    assert_eq!(SIGN_IN_MAX_SKEW_SECS, 60);
    let file = vectors();
    assert_eq!(file["max_age_secs"], SIGN_IN_MAX_AGE_SECS);
    assert_eq!(file["max_skew_secs"], SIGN_IN_MAX_SKEW_SECS);
}

#[test]
fn shared_test_vectors() {
    let file = vectors();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 52);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let signed: SignedMessage = serde_json::from_value(case["signed"].clone()).unwrap();
        for (legacy, field) in [(Legacy::Accept, "valid"), (Legacy::Reject, "valid_reject")] {
            let result = verify_sign_in(
                &signed,
                case["expected_origin"].as_str().unwrap(),
                case["expected_challenge"].as_str().unwrap(),
                case["now"].as_u64().unwrap(),
                legacy,
            );
            assert_eq!(
                result.is_ok(),
                case[field].as_bool().unwrap(),
                "{name} with {legacy:?}: {result:?}"
            );
        }
    }
}

#[test]
fn content_matches_the_vectors_byte_for_byte() {
    let file = vectors();
    let valid = &file["cases"][0];
    assert_eq!(valid["name"], "valid");
    let built = sign_in_content(
        valid["expected_origin"].as_str().unwrap(),
        valid["expected_challenge"].as_str().unwrap(),
        file["iat"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(built, valid["signed"]["content"].as_str().unwrap());
}

#[test]
fn round_trip_returns_the_signer_under_either_setting() {
    let id = Identity::generate();
    let content = sign_in_content(ORIGIN, &challenge(), NOW).unwrap();
    let signed = id.sign_as(SignatureKind::SignIn, &content);
    for legacy in BOTH {
        let key = verify_sign_in(&signed, ORIGIN, &challenge(), NOW, legacy).unwrap();
        assert_eq!(key, id.public_key());
    }
}

#[test]
fn old_sign_in_is_refused() {
    let id = Identity::generate();
    let signed = id.sign_as(
        SignatureKind::SignIn,
        &sign_in_content(ORIGIN, &challenge(), NOW).unwrap(),
    );
    for legacy in BOTH {
        let at = |now: u64| verify_sign_in(&signed, ORIGIN, &challenge(), now, legacy);
        assert!(at(NOW + SIGN_IN_MAX_AGE_SECS).is_ok());
        assert!(at(NOW + SIGN_IN_MAX_AGE_SECS + 1).is_err());
        assert!(at(NOW + 86_400).is_err());
        assert!(at(u64::MAX).is_err());
    }
}

#[test]
fn sign_in_dated_ahead_is_refused() {
    let id = Identity::generate();
    let signed = id.sign_as(
        SignatureKind::SignIn,
        &sign_in_content(ORIGIN, &challenge(), NOW).unwrap(),
    );
    for legacy in BOTH {
        let at = |now: u64| verify_sign_in(&signed, ORIGIN, &challenge(), now, legacy);
        assert!(at(NOW - SIGN_IN_MAX_SKEW_SECS).is_ok());
        assert!(at(NOW - SIGN_IN_MAX_SKEW_SECS - 1).is_err());
        assert!(at(0).is_err());
    }
}

#[test]
fn the_ends_of_the_clock_do_not_overflow() {
    let id = Identity::generate();
    let sign = |iat: u64| {
        id.sign_as(
            SignatureKind::SignIn,
            &sign_in_content(ORIGIN, &challenge(), iat).unwrap(),
        )
    };
    let ok = |iat: u64, now: u64| {
        verify_sign_in(&sign(iat), ORIGIN, &challenge(), now, Legacy::Reject).is_ok()
    };
    assert!(ok(u64::MAX, u64::MAX));
    assert!(ok(u64::MAX, u64::MAX - SIGN_IN_MAX_SKEW_SECS));
    assert!(!ok(u64::MAX, u64::MAX - SIGN_IN_MAX_SKEW_SECS - 1));
    assert!(!ok(u64::MAX, 0));
    assert!(ok(u64::MAX - SIGN_IN_MAX_AGE_SECS, u64::MAX));
    assert!(!ok(u64::MAX - SIGN_IN_MAX_AGE_SECS - 1, u64::MAX));
    assert!(ok(0, 0));
    assert!(!ok(0, u64::MAX));
}

#[test]
fn version_1_needs_the_old_form_accepted() {
    let id = Identity::generate();
    let content = v1_content(ORIGIN, &challenge());
    // Signed as a sign-in or in the old form: version 1 is taken only under Accept.
    #[allow(deprecated)]
    let old_form = id.sign(&content);
    for signed in [id.sign_as(SignatureKind::SignIn, &content), old_form] {
        for now in [0, NOW, u64::MAX] {
            assert!(verify_sign_in(&signed, ORIGIN, &challenge(), now, Legacy::Accept).is_ok());
            assert!(verify_sign_in(&signed, ORIGIN, &challenge(), now, Legacy::Reject).is_err());
        }
    }
}

#[test]
fn version_2_is_never_taken_in_the_old_form() {
    let id = Identity::generate();
    #[allow(deprecated)]
    let signed = id.sign(&sign_in_content(ORIGIN, &challenge(), NOW).unwrap());
    for legacy in BOTH {
        assert!(verify_sign_in(&signed, ORIGIN, &challenge(), NOW, legacy).is_err());
    }
}

#[test]
fn version_2_signed_as_another_kind_is_refused() {
    let id = Identity::generate();
    let content = sign_in_content(ORIGIN, &challenge(), NOW).unwrap();
    for kind in SignatureKind::ALL {
        for legacy in BOTH {
            let signed = id.sign_as(kind, &content);
            assert_eq!(
                verify_sign_in(&signed, ORIGIN, &challenge(), NOW, legacy).is_ok(),
                kind == SignatureKind::SignIn,
                "signed as {kind} with {legacy:?}"
            );
        }
    }
}

#[test]
fn a_fresh_time_does_not_excuse_the_wrong_site_or_challenge() {
    let id = Identity::generate();
    let sign = |origin: &str, c: &str| {
        id.sign_as(
            SignatureKind::SignIn,
            &sign_in_content(origin, c, NOW).unwrap(),
        )
    };
    let other = "cd".repeat(32);
    for legacy in BOTH {
        let elsewhere = sign("https://other.example.com", &challenge());
        assert!(verify_sign_in(&elsewhere, ORIGIN, &challenge(), NOW, legacy).is_err());
        let another = sign(ORIGIN, &other);
        assert!(verify_sign_in(&another, ORIGIN, &challenge(), NOW, legacy).is_err());
    }
}

#[test]
fn content_refuses_bad_origin_or_challenge() {
    for origin in ["", "http://desk.example.com", "https://desk.example.com/"] {
        assert!(
            sign_in_content(origin, &challenge(), NOW).is_err(),
            "{origin:?}"
        );
    }
    for c in ["", "AB", &"ab".repeat(15), &"ab".repeat(65)] {
        assert!(sign_in_content(ORIGIN, c, NOW).is_err(), "{c:?}");
    }
}
