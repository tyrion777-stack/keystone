//! Signing in with a key a browser holds, bound to the site it was signed on and to the time.
//!
//! A bare challenge says nothing about where it was signed. A page on one site could fetch a
//! real challenge from another site, have the person approve it, and pass the signature on. So
//! the browser (the Keystone extension, which knows the page's real origin) signs the origin
//! together with the challenge, and the time it signed, and the service checks all three:
//!
//! 1. The service issues a random challenge: 16 to 64 bytes, lowercase hex, single use.
//! 2. The browser signs `sign_in_content(origin, challenge, iat)` as `SignatureKind::SignIn`,
//!    where `iat` is its clock at the moment the person approves.
//! 3. The service runs `verify_sign_in` with its own origin, the challenge it issued and its
//!    own clock, then marks the challenge used. A signature made on any other site fails, and
//!    so does one made for any other kind of message, one more than
//!    `SIGN_IN_MAX_AGE_SECS` old, and one dated more than `SIGN_IN_MAX_SKEW_SECS` ahead.
//!
//! The content has two versions. Version 2 carries `iat`. Version 1 does not, so nothing in it
//! says when it was signed: it is taken only under `Legacy::Accept`, and goes when that does.

use serde::{Deserialize, Serialize};

use crate::error::KeystoneError;
use crate::identity::{Legacy, SignatureForm, SignatureKind, SignedMessage};
use crate::key::PublicKey;
use crate::request::{is_hex_token, validate_origin};

pub const SIGN_IN_KIND: &str = "keystone.signin";
/// A sign-in signed more than this many seconds before the service's clock is refused.
pub const SIGN_IN_MAX_AGE_SECS: u64 = 300;
/// A sign-in dated more than this many seconds ahead of the service's clock is refused. The
/// allowance is for a browser whose clock runs fast.
pub const SIGN_IN_MAX_SKEW_SECS: u64 = 60;
/// The version with no time. No longer written; read only under `Legacy::Accept`.
const VERSION_1: u32 = 1;
/// The version that carries `iat`.
const VERSION: u32 = 2;
/// Bound on a sign-in's content, checked before parsing.
const MAX_CONTENT_LEN: usize = 1024;

/// Version 1, exactly as it was: four fields and no others.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInContentV1 {
    kind: String,
    v: u32,
    origin: String,
    challenge: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignInContent {
    kind: String,
    v: u32,
    origin: String,
    challenge: String,
    /// When it was signed, by the signer's clock: Unix seconds.
    iat: u64,
}

/// The text a browser signs, as `SignatureKind::SignIn`, to sign in at `origin` with
/// `challenge`. `iat` is the time of signing, in Unix seconds: the clock when the person
/// approves, not when the page asked.
pub fn sign_in_content(origin: &str, challenge: &str, iat: u64) -> Result<String, KeystoneError> {
    validate(origin, challenge)?;
    Ok(serde_json::to_string(&SignInContent {
        kind: SIGN_IN_KIND.into(),
        v: VERSION,
        origin: origin.into(),
        challenge: challenge.into(),
        iat,
    })?)
}

/// The service checks a sign-in against its own origin, the challenge it issued, and `now`,
/// its own clock in Unix seconds. On success it gets the person's key; it must then mark the
/// challenge used.
///
/// The sign-in must have been signed no more than `SIGN_IN_MAX_AGE_SECS` before `now`, and be
/// dated no more than `SIGN_IN_MAX_SKEW_SECS` after it.
///
/// `legacy` says whether what came before is still taken: a sign-in signed in the old form,
/// with no kind, and version 1 content, which has no time and so is never checked against
/// `now`. Under `Legacy::Reject` both are refused. Version 2 is taken only in the
/// domain-separated form, under either setting: it never existed in the old one.
pub fn verify_sign_in(
    signed: &SignedMessage,
    expected_origin: &str,
    expected_challenge: &str,
    now: u64,
    legacy: Legacy,
) -> Result<PublicKey, KeystoneError> {
    let fail = |m: &str| Err(KeystoneError::Request(m.into()));
    if signed.content.len() > MAX_CONTENT_LEN {
        return fail("sign-in is too long");
    }
    let form = signed.verify_as(SignatureKind::SignIn, legacy)?;
    let content = match serde_json::from_str::<SignInContent>(&signed.content) {
        Ok(v2) => Parsed {
            kind: v2.kind,
            v: v2.v,
            origin: v2.origin,
            challenge: v2.challenge,
            iat: Some(v2.iat),
        },
        // Not version 2's five fields: it may still be version 1's four.
        Err(_) => {
            let v1: SignInContentV1 = serde_json::from_str(&signed.content)
                .map_err(|e| KeystoneError::Request(format!("not a sign-in: {e}")))?;
            Parsed {
                kind: v1.kind,
                v: v1.v,
                origin: v1.origin,
                challenge: v1.challenge,
                iat: None,
            }
        }
    };
    if content.kind != SIGN_IN_KIND {
        return fail("kind is not keystone.signin");
    }
    // The version must match the fields that were there: 2 with `iat`, 1 without.
    let iat = match (content.v, content.iat) {
        (VERSION, Some(iat)) => Some(iat),
        (VERSION_1, None) => None,
        _ => return fail("unsupported version"),
    };
    validate(&content.origin, &content.challenge)?;
    if content.origin != expected_origin {
        return fail("signed on a different site");
    }
    if content.challenge != expected_challenge {
        return fail("signed for a different challenge");
    }
    match iat {
        Some(iat) => {
            // An old-form signature under version 2 content is no signature this accepts.
            if form != SignatureForm::Domain {
                return Err(KeystoneError::InvalidSignature);
            }
            // Subtractions the comparison has already made safe: nothing here can overflow.
            if iat > now {
                if iat - now > SIGN_IN_MAX_SKEW_SECS {
                    return fail("signed at a time that has not come yet");
                }
            } else if now - iat > SIGN_IN_MAX_AGE_SECS {
                return fail("signed too long ago");
            }
        }
        None => {
            if legacy != Legacy::Accept {
                return fail("version 1 sign-in, which carries no time, is no longer accepted");
            }
        }
    }
    PublicKey::from_wire(&signed.author)
}

/// A sign-in of either version, once read. `iat` is there for version 2's fields only.
struct Parsed {
    kind: String,
    v: u32,
    origin: String,
    challenge: String,
    iat: Option<u64>,
}

fn validate(origin: &str, challenge: &str) -> Result<(), KeystoneError> {
    validate_origin(origin)?;
    if !is_hex_token(challenge) {
        return Err(KeystoneError::Request(
            "challenge must be 16 to 64 bytes of lowercase hex".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use serde_json::Value;

    const ORIGIN: &str = "https://desk.example.com";
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn shared_test_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../test-vectors/sign_in.json")).unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert!(cases.len() >= 18);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let signed: SignedMessage = serde_json::from_value(case["signed"].clone()).unwrap();
            let result = verify_sign_in(
                &signed,
                case["expected_origin"].as_str().unwrap(),
                case["expected_challenge"].as_str().unwrap(),
                NOW,
                Legacy::Accept,
            );
            assert_eq!(
                result.is_ok(),
                case["valid"].as_bool().unwrap(),
                "{name}: {result:?}"
            );
        }
    }

    /// `sign_in_content` no longer writes version 1. A version 1 sign-in still reads exactly
    /// as it did: the same four fields, in the vectors' own bytes.
    #[test]
    fn version_1_content_reads_as_before() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../test-vectors/sign_in.json")).unwrap();
        let valid = &vectors["cases"][0];
        assert_eq!(valid["name"], "valid");
        let challenge = valid["expected_challenge"].as_str().unwrap();
        let content = valid["signed"]["content"].as_str().unwrap();
        assert_eq!(
            content,
            format!(
                r#"{{"kind":"keystone.signin","v":1,"origin":"{ORIGIN}","challenge":"{challenge}"}}"#
            )
        );
        let id = Identity::generate();
        let signed = id.sign_as(SignatureKind::SignIn, content);
        let key = verify_sign_in(&signed, ORIGIN, challenge, NOW, Legacy::Accept).unwrap();
        assert_eq!(key, id.public_key());
        assert!(verify_sign_in(&signed, ORIGIN, challenge, NOW, Legacy::Reject).is_err());
    }

    #[test]
    fn round_trip_returns_the_signer() {
        let id = Identity::generate();
        let challenge = "ab".repeat(32);
        let content = sign_in_content(ORIGIN, &challenge, NOW).unwrap();
        let signed = id.sign_as(SignatureKind::SignIn, &content);
        for legacy in [Legacy::Accept, Legacy::Reject] {
            let key = verify_sign_in(&signed, ORIGIN, &challenge, NOW, legacy).unwrap();
            assert_eq!(key, id.public_key());
        }
    }

    #[test]
    fn signature_made_on_one_site_fails_at_another() {
        let id = Identity::generate();
        let challenge = "ab".repeat(32);
        let content = sign_in_content("https://other.example.com", &challenge, NOW).unwrap();
        let signed = id.sign_as(SignatureKind::SignIn, &content);
        assert!(verify_sign_in(&signed, ORIGIN, &challenge, NOW, Legacy::Reject).is_err());
    }

    #[test]
    fn content_refuses_bad_origin_or_challenge() {
        let challenge = "ab".repeat(32);
        for origin in [
            "",
            "http://desk.example.com",
            "https://desk.example.com/",
            "HTTPS://x.com",
        ] {
            assert!(
                sign_in_content(origin, &challenge, NOW).is_err(),
                "{origin:?}"
            );
        }
        for c in ["", "AB", &"ab".repeat(15), &"ab".repeat(65), "{\"kind\":1}"] {
            assert!(sign_in_content(ORIGIN, c, NOW).is_err(), "{c:?}");
        }
    }

    #[test]
    fn huge_content_is_refused_before_parsing() {
        // A valid sign-in, padded with whitespace JSON allows, so only the length check can
        // refuse it.
        let id = Identity::generate();
        let challenge = "ab".repeat(32);
        let content = sign_in_content(ORIGIN, &challenge, NOW).unwrap();
        let fits = format!("{content}{}", " ".repeat(MAX_CONTENT_LEN - content.len()));
        let sign = |text: &str| id.sign_as(SignatureKind::SignIn, text);
        assert!(verify_sign_in(&sign(&fits), ORIGIN, &challenge, NOW, Legacy::Reject).is_ok());
        let padded = format!(
            "{content}{}",
            " ".repeat(MAX_CONTENT_LEN + 1 - content.len())
        );
        assert!(verify_sign_in(&sign(&padded), ORIGIN, &challenge, NOW, Legacy::Reject).is_err());
    }
}
