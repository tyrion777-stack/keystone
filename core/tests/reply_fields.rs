//! Reply fields and key fingerprints, through the public API only.
//!
//! A request may say where its answer goes: `relay` and `channel`, inside what the service
//! signs. These tests hold that the two come together or not at all, that each is checked where
//! a request is built and where it is verified, and that a request without them is byte for
//! byte what it was before they existed.

use keystone_core::{
    Identity, Legacy, PublicKey, Purpose, ServiceRequest, SignatureKind, SignedMessage,
    key_fingerprint,
};
use serde_json::{Value, json};

const NOW: u64 = 1_800_000_000;
const ORIGIN: &str = "https://desk.example.com";
const RELAY: &str = "wss://relay.example.com";
const CHANNEL: &str = "c0ffee00c0ffee00";

fn vectors(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn msg(v: &Value) -> SignedMessage {
    serde_json::from_value(v.clone()).unwrap()
}

fn request() -> ServiceRequest {
    ServiceRequest::new("Front desk", ORIGIN, Purpose::CheckIn, None, NOW, 120).unwrap()
}

/// What `verify` says to `content` signed, in the new form, by a fresh service key.
fn verify_content(content: &Value) -> Result<ServiceRequest, String> {
    let signed = Identity::generate().sign_as(SignatureKind::Request, &content.to_string());
    ServiceRequest::verify(&signed, NOW, Legacy::Reject)
        .map(|v| v.request)
        .map_err(|e| e.to_string())
}

/// A request's JSON with these reply fields put in by hand, past the constructor.
fn content_with(relay: Option<&str>, channel: Option<&str>) -> Value {
    let mut content = serde_json::to_value(request()).unwrap();
    if let Some(relay) = relay {
        content["relay"] = json!(relay);
    }
    if let Some(channel) = channel {
        content["channel"] = json!(channel);
    }
    content
}

// --- Shared vectors -----------------------------------------------------------------------

#[test]
fn reply_vectors() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_reply.json"
    ));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 72);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let now = case["now"].as_u64().unwrap();
        for (legacy, field) in [(Legacy::Accept, "valid"), (Legacy::Reject, "valid_reject")] {
            let result = ServiceRequest::verify(&msg(&case["signed"]), now, legacy);
            assert_eq!(
                result.is_ok(),
                case[field].as_bool().unwrap(),
                "vector {name} ({field}): {result:?}"
            );
            let Ok(verified) = result else { continue };
            // What a verifier hands on is what the service signed, or nothing.
            let seen = serde_json::to_value(&verified.request).unwrap();
            let reply = &case["reply"];
            assert_eq!(seen.get("relay"), reply.get("relay"), "vector {name}");
            assert_eq!(seen.get("channel"), reply.get("channel"), "vector {name}");
            assert_eq!(
                verified.request.relay.as_deref(),
                reply["relay"].as_str(),
                "{name}"
            );
            assert_eq!(
                verified.request.channel.as_deref(),
                reply["channel"].as_str(),
                "{name}"
            );
        }
    }
}

/// keystone-core writes `payload`, `relay`, `channel` last and in that order. Every valid
/// vector written that way comes back out of core as the same bytes.
#[test]
fn valid_reply_vectors_serialize_as_they_were_signed() {
    let file = vectors(include_str!(
        "../../test-vectors/service_request_reply.json"
    ));
    let mut checked = 0;
    for case in file["cases"].as_array().unwrap() {
        if case["valid"] != true || case["name"] == "reply_fields_first" {
            continue;
        }
        let content = case["signed"]["content"].as_str().unwrap();
        let request: ServiceRequest = serde_json::from_str(content).unwrap();
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            content,
            "{}",
            case["name"]
        );
        checked += 1;
    }
    assert!(checked >= 14);
}

// --- Requests from before the fields existed ----------------------------------------------

/// The exact bytes 0.2.0 wrote for these requests. If one changes, every signature a service
/// has issued over such a request stops matching its content.
#[test]
fn a_request_without_reply_is_byte_for_byte_as_before() {
    let mut check_in = request();
    check_in.nonce = "a1".repeat(16);
    check_in.issued_at = NOW - 10;
    check_in.expires_at = NOW + 110;
    assert_eq!(
        serde_json::to_string(&check_in).unwrap(),
        r#"{"kind":"keystone.request","v":1,"service":"Front desk","origin":"https://desk.example.com","purpose":"check-in","nonce":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","issued_at":1799999990,"expires_at":1800000110}"#
    );

    let mut sign = ServiceRequest::new(
        "Front desk",
        ORIGIN,
        Purpose::Sign,
        Some("I confirm my address is unchanged.".into()),
        NOW - 10,
        120,
    )
    .unwrap();
    sign.nonce = "a1".repeat(16);
    assert_eq!(
        serde_json::to_string(&sign).unwrap(),
        r#"{"kind":"keystone.request","v":1,"service":"Front desk","origin":"https://desk.example.com","purpose":"sign","nonce":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","issued_at":1799999990,"expires_at":1800000110,"payload":"I confirm my address is unchanged."}"#
    );
}

/// The vector files from before this change: every valid request in them, read into a
/// `ServiceRequest` and written out again, is the bytes that were signed, and carries no reply.
#[test]
fn old_vectors_round_trip_byte_for_byte() {
    let mut checked = 0;
    for text in [
        include_str!("../../test-vectors/service_request.json"),
        include_str!("../../test-vectors/service_request_domain.json"),
    ] {
        for case in vectors(text)["cases"].as_array().unwrap() {
            // One valid case writes a non-ASCII name as a JSON escape, which core never did.
            if case["kind"] != "request"
                || case["valid"] != true
                || case["name"] == "valid_unicode_name"
            {
                continue;
            }
            let content = case["signed"]["content"].as_str().unwrap();
            let request: ServiceRequest = serde_json::from_str(content).unwrap();
            assert_eq!(request.relay, None, "{}", case["name"]);
            assert_eq!(request.channel, None, "{}", case["name"]);
            assert_eq!(
                serde_json::to_string(&request).unwrap(),
                content,
                "{}",
                case["name"]
            );
            assert!(!content.contains("relay") && !content.contains("channel"));
            checked += 1;
        }
    }
    assert!(checked >= 15, "{checked}");
}

// --- The constructor ----------------------------------------------------------------------

#[test]
fn with_reply_sets_both_fields_and_they_are_signed() {
    let desk = Identity::generate();
    let plain = request();
    assert_eq!((plain.relay.as_ref(), plain.channel.as_ref()), (None, None));

    let request = plain.clone().with_reply(RELAY, CHANNEL).unwrap();
    assert_eq!(request.relay.as_deref(), Some(RELAY));
    assert_eq!(request.channel.as_deref(), Some(CHANNEL));
    // Nothing else moved.
    assert_eq!(
        ServiceRequest {
            relay: None,
            channel: None,
            ..request.clone()
        },
        plain
    );

    let text = serde_json::to_string(&request).unwrap();
    assert!(
        text.ends_with(r#","relay":"wss://relay.example.com","channel":"c0ffee00c0ffee00"}"#),
        "{text}"
    );

    let issued = request.sign(&desk).unwrap();
    let seen = ServiceRequest::verify(&issued, NOW, Legacy::Reject).unwrap();
    assert_eq!(seen.request, request);
    assert_eq!(seen.service_key, desk.public_key());

    // The reply fields are under the signature: change one and the request is refused.
    let mut moved = issued.clone();
    moved.content = issued
        .content
        .replace("relay.example.com", "other.example.com");
    assert_ne!(moved.content, issued.content);
    assert!(ServiceRequest::verify(&moved, NOW, Legacy::Accept).is_err());
}

#[test]
fn with_reply_keeps_a_sign_payload_before_the_reply() {
    let request = ServiceRequest::new(
        "Front desk",
        ORIGIN,
        Purpose::Sign,
        Some("ok".into()),
        NOW,
        60,
    )
    .unwrap()
    .with_reply("ws://localhost:8765/ws", CHANNEL)
    .unwrap();
    let text = serde_json::to_string(&request).unwrap();
    assert!(
        text.ends_with(
            r#","payload":"ok","relay":"ws://localhost:8765/ws","channel":"c0ffee00c0ffee00"}"#
        ),
        "{text}"
    );
}

const GOOD_RELAYS: &[&str] = &[
    "wss://relay.example.com",
    "wss://relay.example.com:8443",
    "wss://relay.example.com/ws",
    "wss://relay.example.com:8443/ws/v1",
    "wss://relay.example.com/a/b_c/d-e.f~g",
    "wss://localhost",
    "wss://127.0.0.1:8443",
    "wss://10.0.0.1",
    "ws://localhost",
    "ws://localhost:8765",
    "ws://localhost:8765/ws",
    "ws://127.0.0.1",
    "ws://127.0.0.1:8765",
    "ws://127.0.0.1/ws",
];

const BAD_RELAYS: &[&str] = &[
    "",
    "wss://",
    "wss:///ws",
    "wss://:443",
    "ws://",
    "ws://:8765",
    "relay.example.com",
    "//relay.example.com",
    "wss:relay.example.com",
    "wss:/relay.example.com",
    "https://relay.example.com",
    "http://localhost",
    "WSS://relay.example.com",
    "Wss://relay.example.com",
    "wss://Relay.example.com",
    "wss://relay.example.com.",
    "wss://.relay.example.com",
    "wss://relay..example.com",
    "wss://-relay.example.com",
    "wss://relay_x.example.com",
    // Not this machine, so not without encryption.
    "ws://evil.example.com",
    "ws://relay.example.com:8765",
    "ws://localhost.example.com",
    "ws://localhostx",
    "ws://xlocalhost",
    "ws://LOCALHOST",
    "ws://127.0.0.1.example.com",
    "ws://127.0.0.10",
    "ws://127.0.0.2",
    "ws://127.1",
    "ws://0.0.0.0",
    "ws://192.168.1.10",
    "ws://[::1]",
    "ws://[::1]:8765",
    "wss://[2001:db8::1]",
    // User info, wherever it hides.
    "wss://user@relay.example.com",
    "wss://user:pass@relay.example.com",
    "wss://@relay.example.com",
    "wss://relay.example.com@evil.example.com",
    "wss://relay.example.com:443@evil.example.com",
    "ws://localhost@evil.example.com",
    "ws://localhost:8765@evil.example.com",
    "ws://127.0.0.1@evil.example.com",
    "wss://relay.example.com/@evil.example.com",
    "wss://relay.example.com/ws@evil",
    "wss://relay.example.com\\@evil.example.com",
    "wss://relay.example.com%40evil.example.com",
    // Ports.
    "wss://relay.example.com:",
    "wss://relay.example.com:0",
    "wss://relay.example.com:0443",
    "wss://relay.example.com:65536",
    "wss://relay.example.com:99999",
    "wss://relay.example.com:443x",
    "wss://relay.example.com:-1",
    "wss://relay.example.com:+443",
    "wss://relay.example.com:443:443",
    "ws://localhost:",
    "ws://localhost:x",
    // Paths: the channel goes after one slash, so one spelling only.
    "wss://relay.example.com/",
    "wss://relay.example.com/ws/",
    "wss://relay.example.com//ws",
    "wss://relay.example.com/ws//v1",
    "wss://relay.example.com/.",
    "wss://relay.example.com/..",
    "wss://relay.example.com/ws/../admin",
    "wss://relay.example.com/./ws",
    "wss://relay.example.com/ws?room=1",
    "wss://relay.example.com?room=1",
    "wss://relay.example.com/ws#x",
    "wss://relay.example.com#x",
    "wss://relay.example.com/%2e%2e",
    "wss://relay.example.com/ws;x",
    "wss://relay.example.com/a b",
    "wss://relay.example.com/a\\b",
    "wss://relay.example.com:8443ws",
    // Whitespace, control characters, anything not ASCII.
    " wss://relay.example.com",
    "wss://relay.example.com ",
    "wss://relay.example.com\n",
    "wss://relay.example.com\r\n",
    "wss://relay.example.com\t/ws",
    "wss://relay.example.com\0",
    "ws\ts://relay.example.com",
    "wss://r\u{0435}lay.example.com",
    "wss://relay.example.com/caf\u{e9}",
    "wss://relay.example.com\u{202e}",
];

const GOOD_CHANNELS: &[&str] = &[
    "c0ffee00",
    "c0ffee00c0ffee00",
    "Ab0_-xyz",
    "--------",
    "________",
    "3f2a9c1e-0b7d-4e55-9c1e-0b7d4e553f2a",
];

const BAD_CHANNELS: &[&str] = &[
    "",
    "c0ffee0",
    "c0ffee00/c0ffee00",
    "../../admin",
    "c0ffee00 c0ffee00",
    " c0ffee00",
    "c0ffee00\n",
    "c0ffee00c0ffee00\n",
    "c0ffee00\0",
    "c0ffee00?x=1",
    "c0ffee00#x",
    "c0ffee00%2f",
    "c0ffee00.x",
    "c0ffee00+",
    "c0ffee00=",
    "c0ffee0\u{e9}",
    "c0ffee00\u{202e}",
];

#[test]
fn with_reply_and_verify_agree_on_every_relay() {
    for relay in GOOD_RELAYS {
        let built = request().with_reply(relay, CHANNEL);
        assert!(built.is_ok(), "{relay:?}: {built:?}");
        let seen = verify_content(&content_with(Some(relay), Some(CHANNEL)));
        assert_eq!(
            seen.map(|r| r.relay),
            Ok(Some(relay.to_string())),
            "{relay:?}"
        );
    }
    for relay in BAD_RELAYS {
        assert!(request().with_reply(relay, CHANNEL).is_err(), "{relay:?}");
        let seen = verify_content(&content_with(Some(relay), Some(CHANNEL)));
        assert!(seen.is_err(), "{relay:?} passed verify");
    }
}

#[test]
fn with_reply_and_verify_agree_on_every_channel() {
    let longest = "c".repeat(128);
    let too_long = "c".repeat(129);
    for channel in GOOD_CHANNELS.iter().copied().chain([longest.as_str()]) {
        let built = request().with_reply(RELAY, channel);
        assert!(built.is_ok(), "{channel:?}: {built:?}");
        let seen = verify_content(&content_with(Some(RELAY), Some(channel)));
        assert_eq!(
            seen.map(|r| r.channel),
            Ok(Some(channel.to_string())),
            "{channel:?}"
        );
    }
    for channel in BAD_CHANNELS.iter().copied().chain([too_long.as_str()]) {
        assert!(request().with_reply(RELAY, channel).is_err(), "{channel:?}");
        let seen = verify_content(&content_with(Some(RELAY), Some(channel)));
        assert!(seen.is_err(), "{channel:?} passed verify");
    }
}

#[test]
fn a_relay_is_at_most_512_bytes() {
    let head = "wss://relay.example.com/";
    let at_limit = format!("{head}{}", "a".repeat(512 - head.len()));
    assert_eq!(at_limit.len(), 512);
    assert!(request().with_reply(&at_limit, CHANNEL).is_ok());
    assert!(verify_content(&content_with(Some(&at_limit), Some(CHANNEL))).is_ok());

    let over = format!("{at_limit}a");
    assert!(request().with_reply(&over, CHANNEL).is_err());
    assert!(verify_content(&content_with(Some(&over), Some(CHANNEL))).is_err());

    // Far over: refused, not sliced or panicked on.
    let huge = format!("{head}{}", "a".repeat(100_000));
    assert!(request().with_reply(&huge, CHANNEL).is_err());
    assert!(request().with_reply(RELAY, &"c".repeat(100_000)).is_err());
}

#[test]
fn one_reply_field_without_the_other_is_refused() {
    let err = verify_content(&content_with(Some(RELAY), None)).unwrap_err();
    assert!(err.contains("relay and channel"), "{err}");
    let err = verify_content(&content_with(None, Some(CHANNEL))).unwrap_err();
    assert!(err.contains("relay and channel"), "{err}");
    assert!(verify_content(&content_with(Some(RELAY), Some(CHANNEL))).is_ok());
    assert!(verify_content(&content_with(None, None)).is_ok());

    // A request put together by hand, past `with_reply`, is still caught by the verifier.
    for (relay, channel) in [(Some(RELAY), None), (None, Some(CHANNEL))] {
        let mut by_hand = request();
        by_hand.relay = relay.map(String::from);
        by_hand.channel = channel.map(String::from);
        let issued = by_hand.sign(&Identity::generate()).unwrap();
        assert!(ServiceRequest::verify(&issued, NOW, Legacy::Reject).is_err());
    }
}

#[test]
fn a_reply_field_is_a_string_or_is_left_out() {
    for (relay, channel) in [
        (Value::Null, Value::Null),
        (Value::Null, json!(CHANNEL)),
        (json!(RELAY), Value::Null),
        (json!(1), json!(CHANNEL)),
        (json!(RELAY), json!(12345678)),
        (json!([RELAY]), json!(CHANNEL)),
        (json!({ "url": RELAY }), json!(CHANNEL)),
        (json!(true), json!(true)),
    ] {
        let mut content = serde_json::to_value(request()).unwrap();
        content["relay"] = relay.clone();
        content["channel"] = channel.clone();
        assert!(verify_content(&content).is_err(), "{relay} {channel}");
    }
    // Twice is refused too: a second value must not override the first.
    let once = content_with(Some(RELAY), Some(CHANNEL)).to_string();
    let twice = format!(
        r#"{},"relay":"wss://other.example.com"}}"#,
        &once[..once.len() - 1]
    );
    let signed = Identity::generate().sign_as(SignatureKind::Request, &twice);
    assert!(ServiceRequest::verify(&signed, NOW, Legacy::Reject).is_err());
}

#[test]
fn with_reply_replaces_an_earlier_reply_and_leaves_nothing_half_set() {
    let first = request().with_reply(RELAY, CHANNEL).unwrap();
    let second = first
        .clone()
        .with_reply("wss://other.example.com/ws", "another-channel")
        .unwrap();
    assert_eq!(second.relay.as_deref(), Some("wss://other.example.com/ws"));
    assert_eq!(second.channel.as_deref(), Some("another-channel"));
    // A refused reply gives no request at all, so there is none to sign by mistake.
    assert!(
        first
            .clone()
            .with_reply("ws://evil.example.com", CHANNEL)
            .is_err()
    );
    assert!(first.with_reply(RELAY, "short").is_err());
}

#[test]
fn an_approval_answers_a_request_with_a_reply_as_it_does_any_other() {
    let desk = Identity::generate();
    let person = Identity::generate();
    let issued = request()
        .with_reply(RELAY, CHANNEL)
        .unwrap()
        .sign(&desk)
        .unwrap();
    let seen = ServiceRequest::verify(&issued, NOW, Legacy::Reject).unwrap();
    let approval = seen.approve(&person).unwrap();
    let ok = keystone_core::verify_approval(&approval, &issued, NOW, Legacy::Reject).unwrap();
    assert_eq!(ok.person, person.public_key());
    // The approval signs the request's hash, and the hash covers the reply fields.
    let other = request()
        .with_reply("wss://other.example.com", CHANNEL)
        .unwrap();
    let mut other = other;
    other.nonce = seen.request.nonce.clone();
    let other_issued = other.sign(&desk).unwrap();
    assert!(keystone_core::verify_approval(&approval, &other_issued, NOW, Legacy::Reject).is_err());
}

// --- Key fingerprints ---------------------------------------------------------------------

#[test]
fn key_fingerprint_vectors() {
    let file = vectors(include_str!("../../test-vectors/key_fingerprint.json"));
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let key = PublicKey::from_wire(case["key"].as_str().unwrap());
        assert_eq!(key.is_ok(), case["valid"].as_bool().unwrap(), "{name}");
        let Ok(key) = key else { continue };
        assert_eq!(key.to_wire(), case["wire"].as_str().unwrap(), "{name}");
        assert_eq!(
            key_fingerprint(&key),
            case["fingerprint"].as_str().unwrap(),
            "{name}"
        );
        // The rule, written out here: nothing but the domain, a zero byte and the wire form.
        let mut preimage = b"keystone/v1/key-fingerprint\0".to_vec();
        preimage.extend_from_slice(key.to_wire().as_bytes());
        assert_eq!(
            hex::encode(&preimage),
            case["preimage_hex"].as_str().unwrap(),
            "{name}"
        );
        let hash = hex::encode(&blake3::hash(&preimage).as_bytes()[..10]);
        assert_eq!(key_fingerprint(&key).replace(' ', ""), hash, "{name}");
    }
}

#[test]
fn a_fingerprint_is_five_groups_of_four_lowercase_hex() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let fingerprint = key_fingerprint(&Identity::generate().public_key());
        assert_eq!(fingerprint.len(), 24, "{fingerprint}");
        let groups: Vec<&str> = fingerprint.split(' ').collect();
        assert_eq!(groups.len(), 5, "{fingerprint}");
        for group in groups {
            assert_eq!(group.len(), 4, "{fingerprint}");
            assert!(
                group
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{fingerprint}"
            );
        }
        assert!(seen.insert(fingerprint), "two keys, one fingerprint");
    }
}

#[test]
fn a_fingerprint_belongs_to_the_key_not_to_how_it_was_typed() {
    let key = Identity::generate().public_key();
    let wire = key.to_wire();
    let typed = [
        PublicKey::from_wire(&wire).unwrap(),
        PublicKey::from_wire(&wire.to_uppercase()).unwrap(),
        PublicKey::parse(&key.to_string()).unwrap(),
    ];
    for other in &typed {
        assert_eq!(key_fingerprint(other), key_fingerprint(&key));
    }
}

/// The fingerprint's domain starts like a signing preimage's. It can never be one: no kind of
/// signature has this name, and a fingerprint is a hash, never something a key signs.
#[test]
fn the_fingerprint_domain_is_not_a_signature_kind() {
    assert_eq!(SignatureKind::from_name("key-fingerprint"), None);
}
