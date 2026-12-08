//! Signed requests from a service, and the approvals that answer them.
//!
//! A QR or link used to say `origin: "…"` and the phone believed it. Now a service signs every
//! request with its own Keystone key, and the person's approval signs that exact request back:
//!
//! 1. The service builds a `ServiceRequest` and signs it: a `SignedMessage` whose content is
//!    the request as JSON, signed as `SignatureKind::Request`.
//! 2. The phone runs `ServiceRequest::verify`, shows the service's name, and compares the
//!    service's key with the one it pinned on first link (the app's job, not this crate's).
//! 3. The person approves: `VerifiedRequest::approve` signs the request's hash, the service's
//!    key and the purpose, as `SignatureKind::Approval`, so the approval cannot be replayed
//!    for another request, another service or another purpose, or as any other kind of message.
//! 4. The service runs `verify_approval` against the request it issued, then marks the nonce
//!    used. Remembering used nonces is the service's job; each nonce must be accepted once.
//!
//! A passkey can approve too: use `VerifiedRequest::passkey_challenge` as the WebAuthn
//! challenge. It is `passkey_challenge(SignatureKind::Approval, approval_content)`, so the
//! passkey signature is bound to the same text, and the same kind, as a key's approval.
//!
//! A request may also say where the answer goes: `relay` and `channel`, set with
//! `ServiceRequest::with_reply`. They are inside what the service signs, so the phone sends its
//! answer where the service said and nowhere else; a relay or channel written beside the signed
//! request, in a QR or a link, is not part of it and must be ignored. Both are present or both
//! are absent, and a request without them is the same bytes it always was.
//!
//! A request to pair a new device has the purpose `pair`. It is not approved: the new device
//! answers it with a pair claim (`crate::pair`), so `approve` refuses it. A pair request always
//! carries a `pairing_id`, a nonce of exactly 32 bytes, and a reply whose `channel` is that
//! `pairing_id`, and it lives at most `MAX_PAIR_LIFETIME_SECS`. No other request may carry a
//! `pairing_id`. Build one with `ServiceRequest::new_pair`.
//!
//! The service name is only a label. Anyone can sign a request that claims any name; what the
//! person can trust is the service's key, pinned on first link.

use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::KeystoneError;
use crate::identity::{self, Identity, Legacy, SignatureForm, SignatureKind, SignedMessage};
use crate::key::PublicKey;

pub const REQUEST_KIND: &str = "keystone.request";
pub const APPROVAL_KIND: &str = "keystone.approval";
const VERSION: u32 = 1;

/// The longest a request may stay valid.
pub const MAX_LIFETIME_SECS: u64 = 600;
/// The longest a pair request, and so a whole pairing, may stay valid.
pub const MAX_PAIR_LIFETIME_SECS: u64 = 120;
/// Clocks on phones and desks disagree; this much is tolerated either way.
pub const CLOCK_SKEW_SECS: u64 = 60;

const NONCE_BYTES: usize = 16;
/// The nonce of a pair request is exactly this long.
pub const PAIR_NONCE_BYTES: usize = 32;
/// A pairing id is exactly this long: lowercase hex of this many bytes.
pub const PAIRING_ID_BYTES: usize = 16;
const MAX_NONCE_HEX: usize = 128;
const MAX_SERVICE_NAME_CHARS: usize = 64;
const MAX_ORIGIN_LEN: usize = 256;
const MAX_PAYLOAD_LEN: usize = 2048;
/// The longest `relay`, in bytes.
pub const MAX_RELAY_LEN: usize = 512;
/// The shortest and longest `channel`, in bytes.
pub const MIN_CHANNEL_LEN: usize = 8;
pub const MAX_CHANNEL_LEN: usize = 128;
/// Bound on a signed request or approval's content, checked before parsing.
const MAX_CONTENT_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    /// Link this person's key to the service, once.
    Link,
    /// Prove it is the linked person, now.
    CheckIn,
    /// Sign the text in `payload`.
    Sign,
    /// Pair a new device with the account. Answered with a pair claim (`crate::pair`), never
    /// with an approval.
    Pair,
}

/// What a service asks of a person. Signed by the service as a `SignedMessage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRequest {
    /// Always `keystone.request`, so no other signed message can pass as a request.
    pub kind: String,
    pub v: u32,
    /// The name shown to the person. A label only; trust the key, not the name.
    pub service: String,
    /// The service's web origin, e.g. `https://desk.example.com`.
    pub origin: String,
    pub purpose: Purpose,
    /// 16+ random bytes, lowercase hex. Single use.
    pub nonce: String,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds; at most `MAX_LIFETIME_SECS` after `issued_at`.
    pub expires_at: u64,
    /// The text to sign. Present exactly when `purpose` is `sign`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Where the answer is sent: `wss://host[:port][/path]`, or `ws://` to `localhost` or
    /// `127.0.0.1` for development. Present exactly when `channel` is. Set both with
    /// `with_reply`.
    #[serde(
        default,
        deserialize_with = "string_if_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub relay: Option<String>,
    /// The channel on `relay` the answer is sent to: 8 to 128 of `A-Z a-z 0-9 _ -`.
    #[serde(
        default,
        deserialize_with = "string_if_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub channel: Option<String>,
    /// The pairing this request opens: 16 bytes of lowercase hex, made by the service. Present
    /// exactly when `purpose` is `pair`, and then `channel` is the same string.
    #[serde(
        default,
        deserialize_with = "string_if_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pairing_id: Option<String>,
}

/// A reply field is a string or is left out. `null` is refused, so "no reply" has one spelling.
fn string_if_present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

/// A request whose signature and fields have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRequest {
    /// The key that signed the request. Compare with the key pinned for this service.
    pub service_key: PublicKey,
    pub request: ServiceRequest,
    /// The request's Blake3 content hash, which approvals sign.
    pub hash: String,
}

/// What the person signs to approve a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalContent {
    kind: String,
    v: u32,
    /// The approved request's content hash.
    request: String,
    /// The service key that signed the request, wire form.
    service_key: String,
    purpose: Purpose,
}

/// An approval that matches a request the service issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproval {
    /// The person who approved.
    pub person: PublicKey,
    pub purpose: Purpose,
    /// Mark this used; never accept it again.
    pub nonce: String,
}

impl ServiceRequest {
    /// A new request with a fresh random nonce, valid for `lifetime_secs` from `now`.
    pub fn new(
        service: &str,
        origin: &str,
        purpose: Purpose,
        payload: Option<String>,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<Self, KeystoneError> {
        let mut nonce = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let expires_at = now
            .checked_add(lifetime_secs)
            .ok_or_else(|| KeystoneError::Request("lifetime overflows".into()))?;
        let request = Self {
            kind: REQUEST_KIND.into(),
            v: VERSION,
            service: service.into(),
            origin: origin.into(),
            purpose,
            nonce: hex::encode(nonce),
            issued_at: now,
            expires_at,
            payload,
            relay: None,
            channel: None,
            pairing_id: None,
        };
        request.validate(now)?;
        Ok(request)
    }

    /// A new pair request: the purpose is `pair`, the answer goes to the channel `pairing_id`
    /// on `relay`, and it is valid for `lifetime_secs` from `now`, at most
    /// `MAX_PAIR_LIFETIME_SECS`.
    ///
    /// `pairing_id` and `nonce` come from the caller, who must draw them fresh from a
    /// cryptographic random source for every request. Nothing here draws randomness.
    pub fn new_pair(
        service: &str,
        origin: &str,
        relay: &str,
        pairing_id: &str,
        nonce: &[u8; PAIR_NONCE_BYTES],
        now: u64,
        lifetime_secs: u64,
    ) -> Result<Self, KeystoneError> {
        let expires_at = now
            .checked_add(lifetime_secs)
            .ok_or_else(|| KeystoneError::Request("lifetime overflows".into()))?;
        let request = Self {
            kind: REQUEST_KIND.into(),
            v: VERSION,
            service: service.into(),
            origin: origin.into(),
            purpose: Purpose::Pair,
            nonce: hex::encode(nonce),
            issued_at: now,
            expires_at,
            payload: None,
            relay: Some(relay.into()),
            channel: Some(pairing_id.into()),
            pairing_id: Some(pairing_id.into()),
        };
        request.validate(now)?;
        Ok(request)
    }

    /// Say where the answer to this request goes: the `channel` on `relay`. Both are checked
    /// here exactly as `verify` checks them, and both become part of what `sign` signs. A
    /// reply already set is replaced.
    pub fn with_reply(mut self, relay: &str, channel: &str) -> Result<Self, KeystoneError> {
        validate_relay(relay)?;
        validate_channel(channel)?;
        self.relay = Some(relay.into());
        self.channel = Some(channel.into());
        Ok(self)
    }

    /// Sign this request with the service's identity, as `SignatureKind::Request`.
    pub fn sign(&self, service: &Identity) -> Result<SignedMessage, KeystoneError> {
        Ok(service.sign_as(SignatureKind::Request, &serde_json::to_string(self)?))
    }

    /// Check a signed request: signature, every field, and that it is valid at `now`.
    ///
    /// `legacy` says whether a request signed in the old form, with no kind, is still taken.
    /// A pair request in the old form is refused under either setting.
    pub fn verify(
        signed: &SignedMessage,
        now: u64,
        legacy: Legacy,
    ) -> Result<VerifiedRequest, KeystoneError> {
        if signed.content.len() > MAX_CONTENT_LEN {
            return Err(KeystoneError::Request("request is too long".into()));
        }
        let form = signed.verify_as(SignatureKind::Request, legacy)?;
        let request: ServiceRequest = serde_json::from_str(&signed.content)
            .map_err(|e| KeystoneError::Request(format!("not a request: {e}")))?;
        // No pair request was ever signed in the old form, so none is taken in it, whatever
        // `legacy` says.
        if request.purpose == Purpose::Pair && form == SignatureForm::Legacy {
            return Err(KeystoneError::InvalidSignature);
        }
        request.validate(now)?;
        Ok(VerifiedRequest {
            service_key: PublicKey::from_wire(&signed.author)?,
            request,
            hash: signed.content_hash.clone(),
        })
    }

    fn validate(&self, now: u64) -> Result<(), KeystoneError> {
        let fail = |m: &str| Err(KeystoneError::Request(m.into()));
        if self.kind != REQUEST_KIND {
            return fail("kind is not keystone.request");
        }
        if self.v != VERSION {
            return fail("unsupported version");
        }
        validate_service_name(&self.service)?;
        validate_origin(&self.origin)?;
        validate_nonce(&self.nonce)?;

        if self.expires_at <= self.issued_at {
            return fail("expires before it is issued");
        }
        if self.expires_at - self.issued_at > MAX_LIFETIME_SECS {
            return fail("lifetime is longer than 10 minutes");
        }
        if self.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
            return fail("issued in the future");
        }
        if now >= self.expires_at.saturating_add(CLOCK_SKEW_SECS) {
            return fail("expired");
        }

        match (&self.relay, &self.channel) {
            (None, None) => {}
            (Some(relay), Some(channel)) => {
                validate_relay(relay)?;
                validate_channel(channel)?;
            }
            _ => return fail("relay and channel come together or not at all"),
        }

        match (&self.purpose, &self.pairing_id) {
            (Purpose::Pair, None) => return fail("a pair request needs a pairing_id"),
            (Purpose::Pair, Some(pairing_id)) => {
                validate_pairing_id(pairing_id)?;
                if self.nonce.len() != PAIR_NONCE_BYTES * 2 {
                    return fail("the nonce of a pair request must be exactly 32 bytes");
                }
                if self.expires_at - self.issued_at > MAX_PAIR_LIFETIME_SECS {
                    return fail("a pair request lives at most 120 seconds");
                }
                if self.relay.is_none() || self.channel.as_ref() != Some(pairing_id) {
                    return fail("a pair request needs a relay, and its pairing_id as channel");
                }
            }
            (_, Some(_)) => return fail("only a pair request has a pairing_id"),
            (_, None) => {}
        }

        match (&self.purpose, &self.payload) {
            (Purpose::Sign, None) => fail("a sign request needs a payload"),
            (Purpose::Sign, Some(p)) if p.is_empty() || p.len() > MAX_PAYLOAD_LEN => {
                fail("payload must be 1 to 2048 bytes")
            }
            (Purpose::Link | Purpose::CheckIn | Purpose::Pair, Some(_)) => {
                fail("only a sign request has a payload")
            }
            _ => Ok(()),
        }
    }
}

impl VerifiedRequest {
    /// The person approves this request, signing as `SignatureKind::Approval`.
    ///
    /// A pair request is refused: it is answered with a pair claim (`crate::pair`), which
    /// names the new device's key. An approval names no key, so it must never stand in for one.
    pub fn approve(&self, person: &Identity) -> Result<SignedMessage, KeystoneError> {
        Ok(person.sign_as(SignatureKind::Approval, &self.approval_content()?))
    }

    /// The text the person signs to approve this request, for a key held outside an
    /// `Identity` (a browser extension, a phone app). Sign
    /// `signing_preimage(SignatureKind::Approval, text)`.
    ///
    /// A pair request has no approval: this is an error for one, and so are `approve` and
    /// `passkey_challenge`.
    pub fn approval_content(&self) -> Result<String, KeystoneError> {
        if self.request.purpose == Purpose::Pair {
            return Err(KeystoneError::Request(
                "a pair request is answered with a pair claim, not an approval".into(),
            ));
        }
        let content = ApprovalContent {
            kind: APPROVAL_KIND.into(),
            v: VERSION,
            request: self.hash.clone(),
            service_key: self.service_key.to_wire(),
            purpose: self.request.purpose,
        };
        Ok(serde_json::to_string(&content)?)
    }

    /// Use as the WebAuthn challenge to approve this request with a passkey: 32 bytes,
    /// `passkey_challenge(SignatureKind::Approval, approval_content)`. The passkey signature
    /// is then bound to this exact request, its service key and its purpose, and to being an
    /// approval and nothing else.
    pub fn passkey_challenge(&self) -> Result<Vec<u8>, KeystoneError> {
        let content = self.approval_content()?;
        Ok(identity::passkey_challenge(SignatureKind::Approval, &content).to_vec())
    }
}

/// The service checks an approval against the signed request it issued, at `now` on its own
/// clock. On success, mark `nonce` used and never accept it again.
///
/// `legacy` says whether the old signature form, with no kind, is still taken, for the
/// approval and for the issued request alike.
pub fn verify_approval(
    approval: &SignedMessage,
    issued: &SignedMessage,
    now: u64,
    legacy: Legacy,
) -> Result<VerifiedApproval, KeystoneError> {
    let request = ServiceRequest::verify(issued, now, legacy)?;
    if request.request.purpose == Purpose::Pair {
        return Err(KeystoneError::Request(
            "a pair request is answered with a pair claim, not an approval".into(),
        ));
    }
    if approval.content.len() > MAX_CONTENT_LEN {
        return Err(KeystoneError::Request("approval is too long".into()));
    }
    approval.verify_as(SignatureKind::Approval, legacy)?;
    let content: ApprovalContent = serde_json::from_str(&approval.content)
        .map_err(|e| KeystoneError::Request(format!("not an approval: {e}")))?;
    let fail = |m: &str| Err(KeystoneError::Request(m.into()));
    if content.kind != APPROVAL_KIND {
        return fail("kind is not keystone.approval");
    }
    if content.v != VERSION {
        return fail("unsupported version");
    }
    if content.request != request.hash {
        return fail("approval is for a different request");
    }
    if content.service_key != request.service_key.to_wire() {
        return fail("approval is for a different service key");
    }
    if content.purpose != request.request.purpose {
        return fail("approval is for a different purpose");
    }
    Ok(VerifiedApproval {
        person: PublicKey::from_wire(&approval.author)?,
        purpose: content.purpose,
        nonce: request.request.nonce,
    })
}

/// A name is shown to people, so it must not be able to fake its own layout: no control
/// characters (newlines) and no bidirectional overrides (which can reverse text on screen).
fn validate_service_name(name: &str) -> Result<(), KeystoneError> {
    let chars = name.chars().count();
    if chars == 0 || chars > MAX_SERVICE_NAME_CHARS || name.trim() != name {
        return Err(KeystoneError::Request(
            "service name must be 1 to 64 characters, no outer spaces".into(),
        ));
    }
    let bidi = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    if name.chars().any(|c| c.is_control() || bidi(c)) {
        return Err(KeystoneError::Request(
            "service name has control or direction characters".into(),
        ));
    }
    Ok(())
}

/// `https://host[:port]`, or `http://localhost[:port]` for development. Lowercase, no path,
/// no user info, so one origin has one spelling.
pub(crate) fn validate_origin(origin: &str) -> Result<(), KeystoneError> {
    let bad = || {
        Err(KeystoneError::Request(format!(
            "origin {origin:?} is not allowed"
        )))
    };
    if origin.len() > MAX_ORIGIN_LEN {
        return bad();
    }
    let (host, port) = if let Some(rest) = origin.strip_prefix("https://") {
        rest.split_once(':')
            .map_or((rest, None), |(h, p)| (h, Some(p)))
    } else if let Some(rest) = origin.strip_prefix("http://localhost") {
        if !(rest.is_empty() || rest.starts_with(':')) {
            return bad();
        }
        ("localhost", rest.strip_prefix(':'))
    } else {
        return bad();
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..");
    let port_ok = match port {
        None => true,
        Some(p) => !p.is_empty() && !p.starts_with('0') && p.len() <= 5 && p.parse::<u16>().is_ok(),
    };
    if host_ok && port_ok { Ok(()) } else { bad() }
}

/// Where an answer is sent: `wss://host[:port][/path]`. Unencrypted `ws://` is taken only to
/// this machine, `localhost` or `127.0.0.1`, for development.
///
/// One spelling per relay, and nothing a URL parser could read two ways: the scheme and host
/// are lowercase, and there is no user info, query, fragment, escape or backslash. The path is
/// empty or `/segment` one or more times, each segment of `A-Z a-z 0-9 . _ ~ -` and not `.` or
/// `..`; it does not end in `/`, because the channel is added after one.
pub(crate) fn validate_relay(relay: &str) -> Result<(), KeystoneError> {
    let bad = || {
        Err(KeystoneError::Request(
            "relay must be wss://host[:port][/path], or ws:// to localhost or 127.0.0.1, \
             at most 512 bytes"
                .into(),
        ))
    };
    if relay.len() > MAX_RELAY_LEN {
        return bad();
    }
    let (rest, this_machine_only) = if let Some(rest) = relay.strip_prefix("wss://") {
        (rest, false)
    } else if let Some(rest) = relay.strip_prefix("ws://") {
        (rest, true)
    } else {
        return bad();
    };
    let (authority, path) = rest
        .split_once('/')
        .map_or((rest, None), |(a, p)| (a, Some(p)));
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(h, p)| (h, Some(p)));
    // The host in its one spelling: lowercase letters, digits, `.` and `-`, with no empty label
    // and no `.` or `-` at either end. No room for user info, a bracketed address or anything
    // not ASCII.
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && !host.contains("..");
    // No port, or 1 to 65535 in decimal digits alone (`parse` by itself would take `+443`).
    let port_ok = port.is_none_or(|p| {
        !p.starts_with('0') && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
    });
    if !host_ok || !port_ok {
        return bad();
    }
    if this_machine_only && host != "localhost" && host != "127.0.0.1" {
        return bad();
    }
    let segment_ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    };
    match path {
        Some(path) if !path.split('/').all(segment_ok) => bad(),
        _ => Ok(()),
    }
}

/// A channel on a relay: 8 to 128 of `A-Z a-z 0-9 _ -`, so it is one path segment and nothing
/// else.
pub(crate) fn validate_channel(channel: &str) -> Result<(), KeystoneError> {
    let ok = (MIN_CHANNEL_LEN..=MAX_CHANNEL_LEN).contains(&channel.len())
        && channel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(KeystoneError::Request(
            "channel must be 8 to 128 of A-Z a-z 0-9 _ -".into(),
        ))
    }
}

/// A pairing id: exactly 16 bytes of lowercase hex.
pub(crate) fn validate_pairing_id(pairing_id: &str) -> Result<(), KeystoneError> {
    if pairing_id.len() == PAIRING_ID_BYTES * 2 && is_lower_hex(pairing_id) {
        Ok(())
    } else {
        Err(KeystoneError::Request(
            "pairing_id must be 16 bytes of lowercase hex".into(),
        ))
    }
}

/// Lowercase hex digits only. Says nothing about the length.
pub(crate) fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 16 to 64 bytes of lowercase hex: a nonce, or a sign-in challenge.
pub(crate) fn is_hex_token(s: &str) -> bool {
    s.len() >= NONCE_BYTES * 2
        && s.len() <= MAX_NONCE_HEX
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_nonce(nonce: &str) -> Result<(), KeystoneError> {
    if is_hex_token(nonce) {
        Ok(())
    } else {
        Err(KeystoneError::Request(
            "nonce must be 16 to 64 bytes of lowercase hex".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const NOW: u64 = 1_800_000_000;

    fn msg(v: &Value) -> SignedMessage {
        serde_json::from_value(v.clone()).unwrap()
    }

    #[test]
    fn approval_content_is_what_approve_signs() {
        let service = Identity::generate();
        let person = Identity::generate();
        let request = ServiceRequest::new(
            "Front desk",
            "https://desk.example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap();
        let verified =
            ServiceRequest::verify(&request.sign(&service).unwrap(), NOW, Legacy::Reject).unwrap();
        let content = verified.approval_content().unwrap();
        assert_eq!(verified.approve(&person).unwrap().content, content);
        let issued = request.sign(&service).unwrap();
        let approval = person.sign_as(SignatureKind::Approval, &content);
        assert!(verify_approval(&approval, &issued, NOW, Legacy::Reject).is_ok());
    }

    #[test]
    fn shared_test_vectors() {
        let file: Value =
            serde_json::from_str(include_str!("../../test-vectors/service_request.json")).unwrap();
        for case in file["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let now = case["now"].as_u64().unwrap();
            let valid = case["valid"].as_bool().unwrap();
            match case["kind"].as_str().unwrap() {
                "request" => {
                    let result = ServiceRequest::verify(&msg(&case["signed"]), now, Legacy::Accept);
                    assert_eq!(result.is_ok(), valid, "vector {name}: {result:?}");
                }
                "approval" => {
                    let result = verify_approval(
                        &msg(&case["approval"]),
                        &msg(&case["issued"]),
                        now,
                        Legacy::Accept,
                    );
                    assert_eq!(result.is_ok(), valid, "vector {name}: {result:?}");
                    if let (Ok(ok), Some(person)) = (result, case["person"].as_str()) {
                        assert_eq!(ok.person.to_wire(), person, "vector {name}");
                    }
                }
                other => panic!("unknown kind {other}"),
            }
        }
    }

    #[test]
    fn round_trip_request_and_approval() {
        let desk = Identity::generate();
        let person = Identity::generate();
        let request = ServiceRequest::new(
            "Front desk",
            "https://desk.example.com",
            Purpose::CheckIn,
            None,
            NOW,
            120,
        )
        .unwrap();
        let issued = request.sign(&desk).unwrap();

        let seen = ServiceRequest::verify(&issued, NOW + 5, Legacy::Reject).unwrap();
        assert_eq!(seen.service_key, desk.public_key());
        assert_eq!(seen.request, request);

        let approval = seen.approve(&person).unwrap();
        let ok = verify_approval(&approval, &issued, NOW + 10, Legacy::Reject).unwrap();
        assert_eq!(ok.person, person.public_key());
        assert_eq!(ok.purpose, Purpose::CheckIn);
        assert_eq!(ok.nonce, request.nonce);
    }

    #[test]
    fn approval_for_one_desk_fails_at_another() {
        let desk = Identity::generate();
        let copycat = Identity::generate();
        let person = Identity::generate();
        let request = ServiceRequest::new(
            "Front desk",
            "https://desk.example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap();
        // The copycat re-signs the same content under its own key.
        let real = request.sign(&desk).unwrap();
        let copied = request.sign(&copycat).unwrap();
        assert_eq!(real.content_hash, copied.content_hash);

        let approval = ServiceRequest::verify(&copied, NOW, Legacy::Reject)
            .unwrap()
            .approve(&person)
            .unwrap();
        assert!(verify_approval(&approval, &real, NOW, Legacy::Reject).is_err());
    }

    #[test]
    fn nonces_are_fresh() {
        let a = ServiceRequest::new(
            "Front desk",
            "https://desk.example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap();
        let b = ServiceRequest::new(
            "Front desk",
            "https://desk.example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_eq!(a.nonce.len(), NONCE_BYTES * 2);
    }

    #[test]
    fn new_rejects_what_verify_rejects() {
        let new = |origin: &str, purpose, payload: Option<&str>, life| {
            ServiceRequest::new(
                "Front desk",
                origin,
                purpose,
                payload.map(String::from),
                NOW,
                life,
            )
        };
        assert!(new("http://desk.example.com", Purpose::Link, None, 60).is_err());
        assert!(new("https://desk.example.com", Purpose::Sign, None, 60).is_err());
        assert!(new("https://desk.example.com", Purpose::Link, None, 601).is_err());
        assert!(new("https://desk.example.com", Purpose::Link, None, u64::MAX).is_err());
        assert!(new("https://desk.example.com", Purpose::Sign, Some("ok"), 60).is_ok());
    }

    #[test]
    fn origins() {
        for ok in [
            "https://example.com",
            "https://desk.example.com:8443",
            "http://localhost",
            "http://localhost:8765",
        ] {
            assert!(validate_origin(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "https://",
            "https://:443",
            "https://example.com:",
            "https://example.com:0443",
            "https://.example.com",
            "https://example..com",
            "https://example.com/x",
            "http://localhost.example.com",
            "http://localhostx",
            "ftp://example.com",
            "https://exa mple.com",
            "https://example.com:65536",
        ] {
            assert!(validate_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn malformed_input_errors_without_panic() {
        let id = Identity::generate();
        for content in ["", "{}", "null", "[]", "{\"kind\":1}", &"x".repeat(5000)] {
            for kind in [SignatureKind::Request, SignatureKind::Approval] {
                let signed = id.sign_as(kind, content);
                assert!(
                    ServiceRequest::verify(&signed, NOW, Legacy::Accept).is_err(),
                    "{content:.20}"
                );
                assert!(verify_approval(&signed, &signed, NOW, Legacy::Accept).is_err());
            }
        }
        // Oversized input is refused before any signature check or parsing.
        let huge = id.sign_as(SignatureKind::Request, &"x".repeat(MAX_CONTENT_LEN + 1));
        let err = ServiceRequest::verify(&huge, NOW, Legacy::Accept).unwrap_err();
        assert!(err.to_string().contains("request is too long"), "{err}");
        let small = id.sign_as(SignatureKind::Request, "{}");
        let err = verify_approval(&huge, &small, NOW, Legacy::Accept).unwrap_err();
        assert!(
            !err.to_string().contains("approval is too long"),
            "issued is checked first"
        );
        let issued = ServiceRequest::new(
            "Front desk",
            "https://example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap()
        .sign(&id)
        .unwrap();
        let err = verify_approval(&huge, &issued, NOW, Legacy::Accept).unwrap_err();
        assert!(err.to_string().contains("approval is too long"), "{err}");

        // Times at the edges of u64 must not overflow.
        let mut r = ServiceRequest::new(
            "Front desk",
            "https://example.com",
            Purpose::Link,
            None,
            NOW,
            60,
        )
        .unwrap();
        r.issued_at = u64::MAX - 1;
        r.expires_at = u64::MAX;
        assert!(r.validate(u64::MAX - 1).is_ok());
        assert!(r.validate(u64::MAX).is_err());
        assert!(r.validate(0).is_err());
    }
}
