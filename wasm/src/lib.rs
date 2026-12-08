//! keystone-core's checks for JavaScript, as WebAssembly, so the app and the extension run the
//! same Rust that services run, not a copy of it.
//!
//! One call, JSON in and JSON out: `handle` does the work and is tested natively; the exports
//! at the bottom only move bytes across the WebAssembly boundary. Every answer is
//! `{"ok":true,...}` or `{"ok":false,"error":"..."}`.
//!
//! Every check takes an optional `legacy`: `"accept"` (the default) also takes signatures in
//! the old form, made with no kind; `"reject"` takes the domain-separated form only. Any other
//! value is a bad call. Every check answers with `form`: `"domain"` or `"legacy"`, the form of
//! the signature it checked.
//!
//! Pairing (`docs/PAIRING.md`) has its own calls, all named `pair_…` or `verify_pair_…`. They
//! never take `legacy`: pairing takes the domain-separated form only. WebAssembly has no
//! source of randomness here, so every call that needs random bytes takes them from the caller,
//! as hex, and refuses any other length.
//!
//! The three calls a service makes on a session (`pair_claim`, `pair_confirm`, and
//! `pair_issue` before them) hand the session back as JSON for the service to store. A call
//! the session refuses is still `{"ok":true}`: it ran, and the session it hands back may have
//! changed. Look at `accepted`. When `accepted` is false, `refusal` names why. When `session`
//! is `null` the pairing is over and the stored session must be deleted.

use keystone_core::{
    KeystoneError, Legacy, PairExpected, PairIssue, PairRefusal, PairingSession, PublicKey,
    Purpose, ServiceRequest, SignatureKind, SignedMessage, key_fingerprint, open_pair_envelope,
    pair_code, pair_confirm_content, pair_content, seal_pair_claim, sign_in_content,
    verify_approval, verify_pair_claim, verify_sign_in,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// The `legacy` argument. Left out, it is `accept`; anything but these two words is refused.
#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum LegacyArg {
    #[default]
    Accept,
    Reject,
}

impl From<LegacyArg> for Legacy {
    fn from(arg: LegacyArg) -> Self {
        match arg {
            LegacyArg::Accept => Legacy::Accept,
            LegacyArg::Reject => Legacy::Reject,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Call {
    /// Check a service's signed request at `now` (Unix seconds). Also returns the text the
    /// person signs to approve it, except for a pair request, which has none: there
    /// `approval_content` is left out. `request` in the answer carries `relay` and `channel` when
    /// the service signed them, and neither key when it did not.
    VerifyRequest {
        signed: SignedMessage,
        now: u64,
        #[serde(default)]
        legacy: LegacyArg,
    },
    /// The text a browser signs to sign in at `origin`. `iat` is the time of signing (Unix
    /// seconds): the clock when the person approves.
    SignInContent {
        origin: String,
        challenge: String,
        iat: u64,
    },
    /// What a service runs on a sign-in, at `now` (Unix seconds). A sign-in whose content has
    /// no time (version 1) passes only with `legacy` `"accept"`.
    VerifySignIn {
        signed: SignedMessage,
        origin: String,
        challenge: String,
        now: u64,
        #[serde(default)]
        legacy: LegacyArg,
    },
    /// What a service runs on an approval.
    VerifyApproval {
        approval: SignedMessage,
        issued: SignedMessage,
        now: u64,
        #[serde(default)]
        legacy: LegacyArg,
    },
    /// Check a signature as one kind of message, by the kind's name. The signature and the
    /// kind only: the content is not read.
    VerifyAs {
        signed: SignedMessage,
        kind: String,
        #[serde(default)]
        legacy: LegacyArg,
    },
    /// The fingerprint of a public key given in wire form: what a person compares by eye.
    KeyFingerprint { key: String },
    /// The new device: the text to sign, as kind `pair`, to claim the pairing that the pair
    /// request `signed` opens, for the device's own key `pubkey` (wire form). `nonce` is 16
    /// fresh random bytes, hex. `ts` is the device's clock, and `now` too unless they differ.
    PairContent {
        signed: SignedMessage,
        now: u64,
        pubkey: String,
        nonce: String,
        ts: u64,
    },
    /// The existing device: check a claim against the pair request `signed`, at `now`.
    /// Answers with the new key, its fingerprint and the claim's hash. It does not answer
    /// with the code: the existing device never shows it.
    VerifyPairClaim {
        claim: SignedMessage,
        signed: SignedMessage,
        now: u64,
    },
    /// The new device: the 6-digit code for its own claim, from the claim's content hash.
    PairCode { claim_hash: String },
    /// The existing device: the text to sign, as kind `pair`, to confirm a claim.
    PairConfirmContent {
        pairing_id: String,
        claim_hash: String,
    },
    /// The service: open a pairing. `random` is 48 fresh random bytes, hex. Answers with the
    /// session to store, the pairing id, the claim token, and `request`: the text of the pair
    /// request, for the service to sign as kind `request`.
    PairIssue {
        service: String,
        origin: String,
        relay: String,
        account: String,
        init_key: String,
        lifetime_secs: u64,
        random: String,
        now: u64,
    },
    /// The service: a claim arrives. `key_registered` says whether the claim's author already
    /// belongs to any account: look it up before the call.
    PairClaim {
        session: PairingSession,
        claim_token: String,
        claim: SignedMessage,
        key_registered: bool,
        now: u64,
    },
    /// The service: a confirmation arrives.
    PairConfirm {
        session: PairingSession,
        claim_token: String,
        code: String,
        confirm_sig: SignedMessage,
        now: u64,
    },
    /// The existing device: open an envelope from the relay with `esk`, its one-time X25519
    /// secret (32 bytes, hex). The claim that comes out is not yet checked.
    PairOpen {
        envelope: String,
        esk: String,
        pairing_id: String,
    },
    /// The new device: seal its signed claim to `epk` from the QR code. `random` is 44 fresh
    /// random bytes, hex.
    PairSeal {
        claim: SignedMessage,
        epk: String,
        pairing_id: String,
        random: String,
    },
}

/// Answer one call. Never panics: a bad call is an error answer.
pub fn handle(input: &str) -> String {
    let answer = serde_json::from_str::<Call>(input)
        .map_err(|e| format!("bad call: {e}"))
        .and_then(|call| run(call).map_err(|e| e.to_string()));
    match answer {
        Ok(mut value) => {
            value["ok"] = json!(true);
            value.to_string()
        }
        Err(error) => json!({ "ok": false, "error": error }).to_string(),
    }
}

fn run(call: Call) -> Result<Value, KeystoneError> {
    Ok(match call {
        Call::VerifyRequest {
            signed,
            now,
            legacy,
        } => {
            let verified = ServiceRequest::verify(&signed, now, legacy.into())?;
            let mut answer = json!({
                "service_key": verified.service_key.to_wire(),
                "request": verified.request,
                "hash": verified.hash,
                "form": form(&signed, SignatureKind::Request, legacy)?,
            });
            // A pair request is answered with a claim. It has no approval to sign.
            if verified.request.purpose != Purpose::Pair {
                answer["approval_content"] = json!(verified.approval_content()?);
            }
            answer
        }
        Call::SignInContent {
            origin,
            challenge,
            iat,
        } => {
            json!({ "content": sign_in_content(&origin, &challenge, iat)? })
        }
        Call::VerifySignIn {
            signed,
            origin,
            challenge,
            now,
            legacy,
        } => json!({
            "person": verify_sign_in(&signed, &origin, &challenge, now, legacy.into())?.to_wire(),
            "form": form(&signed, SignatureKind::SignIn, legacy)?,
        }),
        Call::VerifyApproval {
            approval,
            issued,
            now,
            legacy,
        } => {
            let verified = verify_approval(&approval, &issued, now, legacy.into())?;
            json!({
                "person": verified.person.to_wire(),
                "purpose": verified.purpose,
                "nonce": verified.nonce,
                "form": form(&approval, SignatureKind::Approval, legacy)?,
                "request_form": form(&issued, SignatureKind::Request, legacy)?,
            })
        }
        Call::VerifyAs {
            signed,
            kind,
            legacy,
        } => {
            let kind = SignatureKind::from_name(&kind)
                .ok_or_else(|| KeystoneError::Request(format!("unknown kind {kind:?}")))?;
            json!({ "form": form(&signed, kind, legacy)? })
        }
        Call::KeyFingerprint { key } => {
            json!({ "fingerprint": key_fingerprint(&PublicKey::from_wire(&key)?) })
        }
        Call::PairContent {
            signed,
            now,
            pubkey,
            nonce,
            ts,
        } => {
            let expected = pair_expected(&signed, now)?;
            let pubkey = PublicKey::from_wire(&pubkey)?;
            json!({ "content": pair_content(&expected, &pubkey, &random(&nonce, "nonce")?, ts)? })
        }
        Call::VerifyPairClaim { claim, signed, now } => {
            let verified = verify_pair_claim(&claim, &pair_expected(&signed, now)?, now)?;
            json!({
                "new_key": verified.new_key.to_wire(),
                "claim_hash": verified.claim_hash,
                "fingerprint": verified.fingerprint,
            })
        }
        Call::PairCode { claim_hash } => json!({ "code": pair_code(&claim_hash)? }),
        Call::PairConfirmContent {
            pairing_id,
            claim_hash,
        } => json!({ "content": pair_confirm_content(&pairing_id, &claim_hash)? }),
        Call::PairIssue {
            service,
            origin,
            relay,
            account,
            init_key,
            lifetime_secs,
            random: random_hex,
            now,
        } => {
            let init_key = PublicKey::from_wire(&init_key)?;
            let issued = PairingSession::issue(
                &PairIssue {
                    service: &service,
                    origin: &origin,
                    relay: &relay,
                    account: &account,
                    init_key: &init_key,
                    lifetime_secs,
                },
                &random(&random_hex, "random")?,
                now,
            )?;
            json!({
                "session": issued.session,
                "pairing_id": issued.pairing_id,
                "claim_token": issued.claim_token,
                "request": serde_json::to_string(&issued.request)?,
            })
        }
        Call::PairClaim {
            mut session,
            claim_token,
            claim,
            key_registered,
            now,
        } => {
            // A claim that passes is signed by the key it names, in its one wire spelling:
            // the caller's lookup of `claim.author` was a lookup of that key.
            let result = session.claim(&claim_token, &claim, now, |_| key_registered);
            session_answer(
                &session,
                result.map(|claimed| {
                    json!({
                        "new_key": claimed.new_key.to_wire(),
                        "claim_hash": claimed.claim_hash,
                        "fingerprint": claimed.fingerprint,
                    })
                }),
            )
        }
        Call::PairConfirm {
            mut session,
            claim_token,
            code,
            confirm_sig,
            now,
        } => {
            let result = session.confirm(&claim_token, &code, &confirm_sig, now);
            session_answer(
                &session,
                result.map(|confirmed| {
                    json!({ "new_key": confirmed.new_key.to_wire(), "event": confirmed.event })
                }),
            )
        }
        Call::PairOpen {
            envelope,
            esk,
            pairing_id,
        } => json!({ "claim": open_pair_envelope(&envelope, &random(&esk, "esk")?, &pairing_id)? }),
        Call::PairSeal {
            claim,
            epk,
            pairing_id,
            random: random_hex,
        } => json!({
            "envelope": seal_pair_claim(&claim, &epk, &pairing_id, &random(&random_hex, "random")?)?,
        }),
    })
}

/// What a claim must say, from the signed pair request. The request is checked here, in the
/// domain-separated form only, at `now`.
fn pair_expected(signed: &SignedMessage, now: u64) -> Result<PairExpected, KeystoneError> {
    PairExpected::from_request(&ServiceRequest::verify(signed, now, Legacy::Reject)?)
}

/// Exactly `N` bytes from the caller, as lowercase hex. Fewer or more is refused.
fn random<const N: usize>(hex_text: &str, what: &str) -> Result<[u8; N], KeystoneError> {
    let lower = hex_text
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let mut bytes = [0u8; N];
    if hex_text.len() != N * 2 || !lower || hex::decode_to_slice(hex_text, &mut bytes).is_err() {
        return Err(KeystoneError::Pairing(format!(
            "{what} must be exactly {N} bytes of lowercase hex"
        )));
    }
    Ok(bytes)
}

/// The answer to a call on a session: the session as it now is (`null` once it is over), and
/// either what the call gave or why it was refused.
fn session_answer(session: &PairingSession, result: Result<Value, PairRefusal>) -> Value {
    let (mut answer, accepted) = match result {
        Ok(value) => (value, true),
        Err(refusal) => (
            json!({ "refusal": refusal.as_str(), "reason": refusal.to_string() }),
            false,
        ),
    };
    answer["accepted"] = json!(accepted);
    answer["session"] = if session.is_closed() {
        Value::Null
    } else {
        json!(session)
    };
    answer
}

/// Which form `signed` verifies in, as `kind`: `"domain"` or `"legacy"`.
fn form(
    signed: &SignedMessage,
    kind: SignatureKind,
    legacy: LegacyArg,
) -> Result<&'static str, KeystoneError> {
    Ok(signed.verify_as(kind, legacy.into())?.as_str())
}

#[cfg(target_arch = "wasm32")]
mod exports {
    // The boundary: JavaScript asks for a buffer, writes the call's UTF-8 into it, calls
    // `ks_call`, reads the answer, and frees both buffers.

    fn no_randomness(_: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(no_randomness);

    #[unsafe(no_mangle)]
    pub extern "C" fn ks_alloc(len: usize) -> *mut u8 {
        let mut buf = Vec::<u8>::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        std::mem::forget(buf);
        ptr
    }

    /// # Safety
    /// `ptr` and `len` must come from `ks_alloc`, or from an answer of `ks_call`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ks_free(ptr: *mut u8, len: usize) {
        drop(unsafe { Vec::from_raw_parts(ptr, 0, len) });
    }

    /// Takes the call written at `ptr`, frees it, and returns the answer as
    /// `(pointer << 32) | length`. The caller frees the answer with `ks_free`.
    ///
    /// # Safety
    /// `ptr` and `len` must come from `ks_alloc`, with `len` bytes written.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn ks_call(ptr: *mut u8, len: usize) -> u64 {
        let input = unsafe { Vec::from_raw_parts(ptr, len, len) };
        let answer = match std::str::from_utf8(&input) {
            Ok(text) => super::handle(text),
            Err(_) => r#"{"ok":false,"error":"call is not UTF-8"}"#.to_string(),
        };
        let mut bytes = answer.into_bytes().into_boxed_slice();
        let (out_ptr, out_len) = (bytes.as_mut_ptr(), bytes.len());
        std::mem::forget(bytes);
        ((out_ptr as u64) << 32) | out_len as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(v: Value) -> Value {
        serde_json::from_str(&handle(&v.to_string())).unwrap()
    }

    #[test]
    fn service_request_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../test-vectors/service_request.json")).unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let answer = match case["kind"].as_str().unwrap() {
                "request" => call(json!({
                    "op": "verify_request", "signed": case["signed"], "now": case["now"],
                })),
                _ => call(json!({
                    "op": "verify_approval", "approval": case["approval"],
                    "issued": case["issued"], "now": case["now"],
                })),
            };
            assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
        }
    }

    #[test]
    fn sign_in_vectors() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../test-vectors/sign_in.json")).unwrap();
        for case in vectors["cases"].as_array().unwrap() {
            let answer = call(json!({
                "op": "verify_sign_in", "signed": case["signed"],
                "origin": case["expected_origin"], "challenge": case["expected_challenge"],
                "now": 1_800_000_000u64,
            }));
            assert_eq!(answer["ok"], case["valid"], "{}: {answer}", case["name"]);
        }
        // `sign_in_content` writes version 2 now: tests/sign_in_v2.rs checks its bytes.
    }

    #[test]
    fn verified_request_carries_what_the_screen_and_the_approval_need() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../test-vectors/service_request.json")).unwrap();
        let case = &vectors["cases"][0];
        let answer =
            call(json!({"op": "verify_request", "signed": case["signed"], "now": case["now"]}));
        assert_eq!(answer["ok"], true);
        assert_eq!(answer["service_key"], case["signed"]["author"]);
        assert_eq!(answer["hash"], case["signed"]["content_hash"]);
        assert_eq!(answer["request"]["service"], "Front desk");
        let approval: Value =
            serde_json::from_str(answer["approval_content"].as_str().unwrap()).unwrap();
        assert_eq!(approval["kind"], "keystone.approval");
        assert_eq!(approval["request"], case["signed"]["content_hash"]);
    }

    #[test]
    fn bad_calls_are_error_answers() {
        for input in [
            "",
            "null",
            "{}",
            r#"{"op":"nope"}"#,
            r#"{"op":"verify_request"}"#,
            r#"{"op":"verify_request","signed":{},"now":1}"#,
            r#"{"op":"verify_request","signed":null,"now":-1}"#,
            r#"{"op":"sign_in_content","origin":"https://a.example","challenge":"ab","extra":1}"#,
        ] {
            let answer: Value = serde_json::from_str(&handle(input)).unwrap();
            assert_eq!(answer["ok"], false, "{input}");
            assert!(answer["error"].is_string(), "{input}");
        }
    }
}
