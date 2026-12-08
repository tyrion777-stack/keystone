//! Load and abuse tests for the room relay. Every server here listens on 127.0.0.1 only.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use keystone_relay::{serve, Config};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const WAIT: Duration = Duration::from_secs(5);

fn config() -> Config {
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        allowed_origins: vec!["https://desk.example.com".into()],
        ..Config::default()
    }
}

async fn start(config: Config) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, config));
    addr
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

/// One HTTP/1.1 request with no body over a fresh connection.
async fn http(addr: SocketAddr, method: &str, path: &str, extra: &str) -> Reply {
    http_body(addr, method, path, extra, "").await
}

/// One HTTP/1.1 request over a fresh connection.
async fn http_body(addr: SocketAddr, method: &str, path: &str, extra: &str, body: &str) -> Reply {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    timeout(WAIT, s.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Reply {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

struct Room {
    id: String,
    desktop: String,
    phone: String,
}

async fn create_room(addr: SocketAddr) -> Room {
    let r = http(addr, "POST", "/rooms", "").await;
    assert_eq!(r.status, 201, "{}", r.body);
    room_of(&r)
}

fn room_of(r: &Reply) -> Room {
    let v: Value = serde_json::from_str(&r.body).unwrap();
    Room {
        id: v["room"].as_str().unwrap().into(),
        desktop: v["desktop_secret"].as_str().unwrap().into(),
        phone: v["phone_secret"].as_str().unwrap().into(),
    }
}

/// `POST /rooms` with a JSON body.
async fn post_rooms(addr: SocketAddr, body: &str) -> Reply {
    http_body(
        addr,
        "POST",
        "/rooms",
        "Content-Type: application/json\r\n",
        body,
    )
    .await
}

/// `POST /rooms` asking for the room id `id`.
async fn request_room(addr: SocketAddr, id: &str) -> Reply {
    post_rooms(addr, &json!({ "room": id }).to_string()).await
}

async fn open(addr: SocketAddr, room: &str) -> Ws {
    let (ws, _) = connect_async(format!("ws://{addr}/ws/{room}"))
        .await
        .unwrap();
    ws
}

async fn join(addr: SocketAddr, room: &str, role: &str, secret: &str) -> Ws {
    let mut ws = open(addr, room).await;
    let hello = json!({ "type": "ks_join", "role": role, "secret": secret });
    ws.send(Message::text(hello.to_string())).await.unwrap();
    ws
}

/// What the relay did with this socket: the next text frame, or the close code.
#[derive(Debug, PartialEq)]
enum Got {
    Text(String),
    Close(u16),
    /// The connection ended without a close frame (e.g. a protocol error).
    Ended,
}

async fn next(ws: &mut Ws) -> Got {
    loop {
        match timeout(WAIT, ws.next())
            .await
            .expect("relay never answered")
        {
            Some(Ok(Message::Text(t))) => return Got::Text(t.to_string()),
            Some(Ok(Message::Close(Some(f)))) => return Got::Close(f.code.into()),
            Some(Ok(Message::Close(None))) => return Got::Close(1005),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return Got::Ended,
        }
    }
}

const PAYLOAD: &str = r#"{"signature":"ab","pubkey":"cd"}"#;

#[tokio::test]
async fn a_room_has_two_distinct_secrets_of_at_least_128_bits() {
    let addr = start(config()).await;
    let a = create_room(addr).await;
    let b = create_room(addr).await;
    for s in [&a.desktop, &a.phone] {
        assert!(
            s.len() >= 32 && s.chars().all(|c| c.is_ascii_hexdigit()),
            "{s}"
        );
    }
    assert!(a.id.len() >= 32);
    assert_ne!(a.desktop, a.phone);
    assert_ne!(a.id, b.id);
    assert_ne!(a.phone, b.phone);
}

#[tokio::test]
async fn the_phone_answer_reaches_the_desktop_once() {
    let addr = start(config()).await;
    let room = create_room(addr).await;
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut desk).await, Got::Close(1000));
    assert_eq!(next(&mut phone).await, Got::Close(1000));
}

#[tokio::test]
async fn an_answer_sent_before_the_desktop_joins_waits_for_it() {
    let addr = start(config()).await;
    let room = create_room(addr).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut phone).await, Got::Close(1000));
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
}

#[tokio::test]
async fn a_second_phone_cannot_answer_or_overwrite() {
    let addr = start(config()).await;
    let room = create_room(addr).await;

    let mut first = join(addr, &room.id, "phone", &room.phone).await;
    // While the first phone holds the room.
    let mut second = join(addr, &room.id, "phone", &room.phone).await;
    assert_eq!(next(&mut second).await, Got::Close(4409));

    first.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut first).await, Got::Close(1000));

    // After the room has its answer, before the desktop has collected it.
    let mut third = join(addr, &room.id, "phone", &room.phone).await;
    third
        .send(Message::text(r#"{"signature":"evil"}"#))
        .await
        .ok();
    assert_eq!(next(&mut third).await, Got::Close(4409));

    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));

    // After delivery the room is gone.
    let mut late = join(addr, &room.id, "phone", &room.phone).await;
    assert_eq!(next(&mut late).await, Got::Close(4404));
}

#[tokio::test]
async fn a_second_desktop_is_refused() {
    let addr = start(config()).await;
    let room = create_room(addr).await;
    let _desk = join(addr, &room.id, "desktop", &room.desktop).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut other = join(addr, &room.id, "desktop", &room.desktop).await;
    assert_eq!(next(&mut other).await, Got::Close(4409));
}

#[tokio::test]
async fn a_wrong_role_secret_is_refused_and_does_not_burn_the_room() {
    let addr = start(config()).await;
    let room = create_room(addr).await;
    let other = create_room(addr).await;

    for (role, secret) in [
        ("phone", room.desktop.as_str()),
        ("desktop", room.phone.as_str()),
        ("phone", other.phone.as_str()),
        ("phone", &"0".repeat(64)),
        ("phone", "not hex"),
        ("phone", ""),
    ] {
        let mut ws = join(addr, &room.id, role, secret).await;
        assert_eq!(next(&mut ws).await, Got::Close(4401), "{role} {secret}");
    }

    let mut ws = open(addr, &room.id).await;
    ws.send(Message::text(
        json!({"type": "ks_join", "role": "admin", "secret": room.phone}).to_string(),
    ))
    .await
    .unwrap();
    assert_eq!(next(&mut ws).await, Got::Close(4400));

    // The real phone and desktop still work.
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
}

#[tokio::test]
async fn a_message_that_is_not_a_join_is_refused() {
    let addr = start(config()).await;
    let room = create_room(addr).await;
    let mut ws = open(addr, &room.id).await;
    ws.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut ws).await, Got::Close(4400));

    let mut ws = open(addr, &room.id).await;
    ws.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    assert_eq!(next(&mut ws).await, Got::Close(4400));
}

#[tokio::test]
async fn an_unknown_room_is_refused() {
    let addr = start(config()).await;
    let mut ws = join(addr, &"a".repeat(32), "phone", &"0".repeat(64)).await;
    assert_eq!(next(&mut ws).await, Got::Close(4404));
}

#[tokio::test]
async fn a_malformed_room_id_is_refused_before_upgrade() {
    let addr = start(config()).await;
    let long = "a".repeat(200);
    for id in ["short", long.as_str(), "has.dots.in.it"] {
        assert!(
            connect_async(format!("ws://{addr}/ws/{id}")).await.is_err(),
            "{id}"
        );
    }
}

#[tokio::test]
async fn room_flooding_from_one_ip_is_capped() {
    let addr = start(Config {
        max_rooms_per_ip: 3,
        ..config()
    })
    .await;
    let mut rooms = Vec::new();
    for _ in 0..3 {
        rooms.push(create_room(addr).await);
    }
    for _ in 0..20 {
        assert_eq!(http(addr, "POST", "/rooms", "").await.status, 429);
    }

    // Finishing a room frees its slot.
    let room = rooms.pop().unwrap();
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut desk).await, Got::Close(1000));
    create_room(addr).await;
}

#[tokio::test]
async fn the_relay_holds_a_bounded_number_of_rooms() {
    let addr = start(Config {
        max_rooms: 2,
        max_rooms_per_ip: 100,
        ..config()
    })
    .await;
    create_room(addr).await;
    create_room(addr).await;
    assert_eq!(http(addr, "POST", "/rooms", "").await.status, 503);
}

#[tokio::test]
async fn an_oversized_message_is_refused_and_never_delivered() {
    let addr = start(Config {
        max_message_bytes: 1024,
        ..config()
    })
    .await;
    let room = create_room(addr).await;
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    let big = format!(r#"{{"signature":"{}"}}"#, "a".repeat(4096));
    phone.send(Message::text(big)).await.ok();
    let got = next(&mut phone).await;
    assert!(matches!(got, Got::Close(1009) | Got::Ended), "{got:?}");
    // The desktop hears that no answer is coming, and never sees the big message.
    assert_eq!(next(&mut desk).await, Got::Close(4410));

    // An oversized join message is refused too.
    let room = create_room(addr).await;
    let mut ws = join(addr, &room.id, "phone", &"f".repeat(4096)).await;
    let got = next(&mut ws).await;
    assert!(matches!(got, Got::Close(1009) | Got::Ended), "{got:?}");
}

#[tokio::test]
async fn an_expired_room_is_refused() {
    let addr = start(Config {
        room_ttl: Duration::from_millis(300),
        ..config()
    })
    .await;
    let room = create_room(addr).await;
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    // The waiting desktop is told the room timed out.
    assert_eq!(next(&mut desk).await, Got::Close(4408));
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    assert_eq!(next(&mut phone).await, Got::Close(4404));

    // A room nobody joined expires too, and frees its slot.
    let room = create_room(addr).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    assert_eq!(next(&mut phone).await, Got::Close(4404));
}

#[tokio::test]
async fn an_idle_socket_is_closed() {
    let addr = start(Config {
        idle_timeout: Duration::from_millis(300),
        ..config()
    })
    .await;
    let room = create_room(addr).await;

    // Never says who it is.
    let mut silent = open(addr, &room.id).await;
    assert_eq!(next(&mut silent).await, Got::Close(4408));

    // Joins as the phone, then never answers: the desktop is told no answer is coming.
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    assert_eq!(next(&mut phone).await, Got::Close(4408));
    assert_eq!(next(&mut desk).await, Got::Close(4410));
}

#[tokio::test]
async fn many_rooms_at_once_all_deliver() {
    let addr = start(Config {
        max_rooms_per_ip: 64,
        ..config()
    })
    .await;
    let mut tasks = Vec::new();
    for i in 0..64 {
        tasks.push(tokio::spawn(async move {
            let room = create_room(addr).await;
            let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
            let mut phone = join(addr, &room.id, "phone", &room.phone).await;
            let msg = format!(r#"{{"n":{i}}}"#);
            phone.send(Message::text(msg.clone())).await.unwrap();
            assert_eq!(next(&mut desk).await, Got::Text(msg));
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn cors_allows_only_listed_origins() {
    let addr = start(config()).await;
    let preflight = |origin: &'static str| {
        format!(
            "Origin: {origin}\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type\r\n"
        )
    };

    let ok = http(
        addr,
        "OPTIONS",
        "/rooms",
        &preflight("https://desk.example.com"),
    )
    .await;
    assert!(
        ok.head
            .contains("access-control-allow-origin: https://desk.example.com"),
        "{}",
        ok.head
    );

    let bad = http(
        addr,
        "OPTIONS",
        "/rooms",
        &preflight("https://evil.example.com"),
    )
    .await;
    assert!(
        !bad.head.contains("access-control-allow-origin"),
        "{}",
        bad.head
    );

    let post = http(
        addr,
        "POST",
        "/rooms",
        "Origin: https://evil.example.com\r\n",
    )
    .await;
    assert!(
        !post.head.contains("access-control-allow-origin"),
        "{}",
        post.head
    );
}

#[tokio::test]
async fn an_empty_origin_list_allows_no_origin() {
    let addr = start(Config {
        allowed_origins: vec![],
        ..config()
    })
    .await;
    for origin in ["https://desk.example.com", "null"] {
        let r = http(
            addr,
            "OPTIONS",
            "/rooms",
            &format!("Origin: {origin}\r\nAccess-Control-Request-Method: POST\r\n"),
        )
        .await;
        assert!(
            !r.head.contains("access-control-allow-origin"),
            "{}",
            r.head
        );
    }
}

#[test]
fn config_reads_the_environment_with_safe_defaults() {
    let none = |_: &str| None::<String>;
    let c = Config::from_lookup(none).unwrap();
    assert!(c.allowed_origins.is_empty());
    assert!(!c.legacy_rooms);
    assert!(c.room_ttl <= Duration::from_secs(600));
    assert!(c.max_rooms_per_ip <= 64);
    assert!(c.max_message_bytes <= 64 * 1024);
    assert!(c.idle_timeout <= Duration::from_secs(60));

    let c = Config::from_lookup(|k| match k {
        "KEYSTONE_RELAY_ALLOWED_ORIGINS" => {
            Some("https://a.example.com, https://b.example.com:8443".into())
        }
        "KEYSTONE_RELAY_ROOM_TTL_SECS" => Some("60".into()),
        "KEYSTONE_RELAY_LEGACY_ROOMS" => Some("true".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        c.allowed_origins,
        vec!["https://a.example.com", "https://b.example.com:8443"]
    );
    assert_eq!(c.room_ttl, Duration::from_secs(60));
    assert!(c.legacy_rooms);

    for (k, v) in [
        ("KEYSTONE_RELAY_ALLOWED_ORIGINS", "*"),
        ("KEYSTONE_RELAY_ALLOWED_ORIGINS", "example.com"),
        ("KEYSTONE_RELAY_ALLOWED_ORIGINS", "https://example.com/path"),
        ("KEYSTONE_RELAY_ROOM_TTL_SECS", "0"),
        ("KEYSTONE_RELAY_MAX_ROOMS_PER_IP", "lots"),
        ("KEYSTONE_RELAY_MAX_MESSAGE_BYTES", "0"),
        ("KEYSTONE_RELAY_LEGACY_ROOMS", "maybe"),
    ] {
        assert!(
            Config::from_lookup(|key| (key == k).then(|| v.to_string())).is_err(),
            "{k}={v}"
        );
    }
}

// Rooms whose id the desktop asks for: `POST /rooms` with `{"room": <32 lowercase hex>}`. A
// pairing's channel is picked by the service and signed, so the desktop must be able to open
// exactly that room. The relay still makes both secrets.

const ASKED: &str = "00112233445566778899aabbccddeeff";

#[tokio::test]
async fn a_requested_room_id_carries_the_answer_end_to_end() {
    let addr = start(config()).await;
    let r = request_room(addr, ASKED).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let room = room_of(&r);
    assert_eq!(room.id, ASKED);
    for s in [&room.desktop, &room.phone] {
        assert!(
            s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()),
            "{s}"
        );
    }
    assert_ne!(room.desktop, room.phone);

    // The secrets are the relay's own, fresh for every room: asking for an id fixes neither.
    let other = room_of(&request_room(addr, "ffeeddccbbaa99887766554433221100").await);
    assert_ne!(room.desktop, other.desktop);
    assert_ne!(room.phone, other.phone);

    // The id alone opens nothing.
    let mut stranger = join(addr, ASKED, "phone", &"0".repeat(64)).await;
    assert_eq!(next(&mut stranger).await, Got::Close(4401));

    let mut desk = join(addr, ASKED, "desktop", &room.desktop).await;
    let mut phone = join(addr, ASKED, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut desk).await, Got::Close(1000));
    assert_eq!(next(&mut phone).await, Got::Close(1000));
}

#[tokio::test]
async fn a_requested_id_that_is_live_is_refused_and_replaces_nothing() {
    let addr = start(config()).await;
    let room = room_of(&request_room(addr, ASKED).await);
    let again = request_room(addr, ASKED).await;
    assert_eq!(again.status, 409, "{}", again.body);
    assert!(!again.body.contains(&room.desktop) && !again.body.contains(&room.phone));

    // An id the relay made up itself cannot be asked for either while it lives.
    let issued = create_room(addr).await;
    assert_eq!(request_room(addr, &issued.id).await.status, 409);

    // The first room is untouched: its secrets still work.
    let mut desk = join(addr, ASKED, "desktop", &room.desktop).await;
    let mut phone = join(addr, ASKED, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
}

#[tokio::test]
async fn a_requested_id_that_was_used_is_refused_until_it_expires() {
    let addr = start(Config {
        room_ttl: Duration::from_millis(1500),
        ..config()
    })
    .await;
    let room = room_of(&request_room(addr, ASKED).await);
    let mut desk = join(addr, ASKED, "desktop", &room.desktop).await;
    let mut phone = join(addr, ASKED, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut desk).await, Got::Close(1000));
    assert_eq!(next(&mut phone).await, Got::Close(1000));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Answered and finished, but not yet expired: the id is not handed out again, and the
    // old secrets open nothing.
    assert_eq!(request_room(addr, ASKED).await.status, 409);
    let mut late = join(addr, ASKED, "phone", &room.phone).await;
    assert_eq!(next(&mut late).await, Got::Close(4409));
    let mut late = join(addr, ASKED, "desktop", &room.desktop).await;
    assert_eq!(next(&mut late).await, Got::Close(4409));

    // A desktop that left without an answer has used its id too.
    let other = "ffeeddccbbaa99887766554433221100";
    let left = room_of(&request_room(addr, other).await);
    let mut desk = join(addr, other, "desktop", &left.desktop).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    desk.close(None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(request_room(addr, other).await.status, 409);

    // Once it has expired the id is free, with new secrets.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let fresh = request_room(addr, ASKED).await;
    assert_eq!(fresh.status, 201, "{}", fresh.body);
    let fresh = room_of(&fresh);
    assert_ne!(fresh.desktop, room.desktop);
    assert_ne!(fresh.phone, room.phone);
}

#[tokio::test]
async fn a_malformed_room_request_is_refused() {
    let addr = start(config()).await;
    let padded = format!(r#"{{"room":"{ASKED}"{}}}"#, " ".repeat(8192));
    let huge = format!(r#"{{"room":"{}"}}"#, "a".repeat(1 << 20));
    let bodies: Vec<String> = [
        // Not exactly 32 lowercase hex.
        r#"{"room":"00112233445566778899aabbccddeef"}"#,
        r#"{"room":"00112233445566778899aabbccddeeff0"}"#,
        r#"{"room":"00112233445566778899AABBCCDDEEFF"}"#,
        r#"{"room":"0011223344556677-899aabbccddeeff"}"#,
        r#"{"room":"g0112233445566778899aabbccddeeff"}"#,
        r#"{"room":""}"#,
        r#"{"room":" 00112233445566778899aabbccddeeff"}"#,
        r#"{"room":"3f2a9c1e-0b7d-4e55-9a7c-2d1f0e8b6a44"}"#,
        // Not the one field, as a string.
        r#"{"room":112233445566778899}"#,
        r#"{"room":null}"#,
        r#"{"room":["00112233445566778899aabbccddeeff"]}"#,
        r#"{}"#,
        r#"{"id":"00112233445566778899aabbccddeeff"}"#,
        r#"{"room":"00112233445566778899aabbccddeeff","desktop_secret":"00"}"#,
        r#"{"room":"00112233445566778899aabbccddeeff","room":"ffeeddccbbaa99887766554433221100"}"#,
        // Not a JSON object.
        r#"["00112233445566778899aabbccddeeff"]"#,
        r#""00112233445566778899aabbccddeeff""#,
        "00112233445566778899aabbccddeeff",
        "null",
        " ",
        r#"{"room":"00112233445566778899aabbccddeeff""#,
        "room=00112233445566778899aabbccddeeff",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([padded, huge])
    .collect();
    for body in &bodies {
        let shown: String = body.chars().take(80).collect();
        let r = post_rooms(addr, body).await;
        assert_eq!(r.status, 400, "{shown}");
        assert!(!r.body.contains("secret"), "{shown}");
    }

    // None of them made a room or used the id up.
    let mut nobody = open(addr, ASKED).await;
    assert_eq!(next(&mut nobody).await, Got::Close(4404));
    assert_eq!(request_room(addr, ASKED).await.status, 201);
}

#[tokio::test]
async fn an_empty_body_still_gets_an_id_from_the_relay() {
    let addr = start(config()).await;
    let r = post_rooms(addr, "").await;
    assert_eq!(r.status, 201, "{}", r.body);
    let room = room_of(&r);
    assert!(room.id.len() == 32 && room.id != ASKED, "{}", room.id);
}

#[tokio::test]
async fn requested_rooms_count_toward_the_per_ip_cap() {
    let addr = start(Config {
        max_rooms_per_ip: 3,
        ..config()
    })
    .await;
    let ids = [
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
        "00000000000000000000000000000003",
    ];
    let mut rooms = Vec::new();
    for id in ids {
        rooms.push(room_of(&request_room(addr, id).await));
    }
    for _ in 0..10 {
        assert_eq!(request_room(addr, ASKED).await.status, 429);
    }
    assert_eq!(http(addr, "POST", "/rooms", "").await.status, 429);
    // Over the cap is over the cap, whatever id is asked for: no word on which ids are live.
    assert_eq!(request_room(addr, ids[0]).await.status, 429);

    // A requested room that was used keeps its id, and so its slot, until it expires:
    // otherwise one address could park used ids without limit.
    let room = rooms.pop().unwrap();
    let mut desk = join(addr, &room.id, "desktop", &room.desktop).await;
    let mut phone = join(addr, &room.id, "phone", &room.phone).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut desk).await, Got::Close(1000));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(request_room(addr, ASKED).await.status, 429);
    assert_eq!(http(addr, "POST", "/rooms", "").await.status, 429);
}

#[tokio::test]
async fn requested_rooms_count_toward_the_total_cap() {
    let addr = start(Config {
        max_rooms: 2,
        max_rooms_per_ip: 100,
        ..config()
    })
    .await;
    assert_eq!(request_room(addr, ASKED).await.status, 201);
    create_room(addr).await;
    assert_eq!(
        request_room(addr, "ffeeddccbbaa99887766554433221100")
            .await
            .status,
        503
    );
    assert_eq!(http(addr, "POST", "/rooms", "").await.status, 503);
}

#[tokio::test]
async fn a_requested_id_cannot_take_a_legacy_room() {
    let addr = start(Config {
        legacy_rooms: true,
        ..config()
    })
    .await;
    let mut desk = open(addr, ASKED).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(request_room(addr, ASKED).await.status, 409);

    // The waiting legacy desktop still gets its answer.
    let mut phone = open(addr, ASKED).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
}

// The compatibility path: rooms named by the desktop, no secrets, for clients that predate
// ks_join. Off unless configured.

#[tokio::test]
async fn legacy_rooms_are_off_by_default() {
    let addr = start(config()).await;
    let mut desk = open(addr, "3f2a9c1e-0b7d-4e55-9a7c-2d1f0e8b6a44").await;
    assert_eq!(next(&mut desk).await, Got::Close(4404));
}

#[tokio::test]
async fn legacy_rooms_answer_once_with_limits() {
    let addr = start(Config {
        legacy_rooms: true,
        max_message_bytes: 1024,
        ..config()
    })
    .await;
    let id = "3f2a9c1e-0b7d-4e55-9a7c-2d1f0e8b6a44";
    let mut desk = open(addr, id).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut phone = open(addr, id).await;
    phone.send(Message::text(PAYLOAD)).await.unwrap();
    assert_eq!(next(&mut desk).await, Got::Text(PAYLOAD.into()));
    assert_eq!(next(&mut phone).await, Got::Close(1000));

    // The used name cannot be claimed again, as a waiter or as an answer.
    let mut again = open(addr, id).await;
    assert_eq!(next(&mut again).await, Got::Close(4409));

    // Oversized answers are refused here too.
    let id = "c0ffee00c0ffee00c0ffee00";
    let mut desk = open(addr, id).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut phone = open(addr, id).await;
    phone.send(Message::text("a".repeat(4096))).await.ok();
    assert_eq!(next(&mut desk).await, Got::Close(4410));
}

#[tokio::test]
async fn legacy_rooms_count_toward_the_per_ip_cap() {
    let addr = start(Config {
        legacy_rooms: true,
        max_rooms_per_ip: 2,
        ..config()
    })
    .await;
    let _a = open(addr, "legacy-room-0001").await;
    let _b = open(addr, "legacy-room-0002").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = open(addr, "legacy-room-0003").await;
    assert_eq!(next(&mut c).await, Got::Close(4429));
    assert_eq!(http(addr, "POST", "/rooms", "").await.status, 429);
}

#[tokio::test]
async fn the_page_loads_no_third_party_script() {
    let addr = start(Config {
        static_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/static").into(),
        ..config()
    })
    .await;
    let page = http(addr, "GET", "/", "").await;
    assert_eq!(page.status, 200);
    assert!(
        page.head
            .contains("content-security-policy: default-src 'self'"),
        "{}",
        page.head
    );
    for src in page.body.split("src=\"").skip(1) {
        let src = src.split('"').next().unwrap();
        assert!(!src.contains("//"), "external script {src}");
    }
    assert_eq!(
        http(addr, "GET", "/vendor/qrcode.min.js", "").await.status,
        200
    );
}
