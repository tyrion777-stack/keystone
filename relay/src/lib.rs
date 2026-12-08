//! The room relay: carries one answer from a phone to the screen that showed the QR code.
//!
//! # Protocol
//!
//! 1. The desktop (the screen) calls `POST /rooms`. The relay answers `201` with
//!    `{"room": <32 hex>, "desktop_secret": <64 hex>, "phone_secret": <64 hex>, "expires_in": <s>}`.
//!    Each secret is 256 bits from the operating system's CSPRNG. The desktop keeps its own
//!    secret and puts `room` and `phone_secret` in the QR code.
//!
//!    The desktop may ask for the room's id: `POST /rooms` with the JSON body
//!    `{"room": <exactly 32 lowercase hex>}` and nothing else in it. That is for an answer whose
//!    place is already fixed, such as a pairing, where the service signs the channel before
//!    the desktop reaches the relay. The answer is the same `201`, with that id and two fresh
//!    secrets: the id alone still opens nothing. An id that is live, or that was asked for
//!    before and has not yet expired (used or not), is refused with `409`; a body that is
//!    not exactly that is refused with `400`. No body: the relay picks the id, as above.
//! 2. Each side opens `GET /ws/{room}` and sends one text frame first:
//!    `{"type":"ks_join","role":"desktop"|"phone","secret":<its secret>}`.
//!    Secrets are compared in constant time.
//! 3. The phone then sends its answer as one text frame. The relay closes the phone with 1000
//!    once the answer is accepted. The desktop receives the answer verbatim as one text frame,
//!    then a 1000 close. If the phone answers before the desktop joins, the answer waits in the
//!    room until the desktop joins or the room expires.
//!
//! One desktop and one phone per room, one answer per room: a second of either is refused,
//! and an answer is never replaced. A wrong secret is refused without using up the room.
//!
//! A room whose id the relay picked is forgotten once its desktop is done. A room whose id was
//! asked for is kept until it expires, finished or not, so the id cannot be handed out twice;
//! until then it counts toward the limits like any live room.
//!
//! Close codes: 1000 delivered; 1009 message too big; 4400 not a valid join or an unexpected
//! frame; 4401 wrong secret; 4404 no such room (unknown or expired); 4408 timed out (idle
//! socket, or the room expired while the desktop waited); 4409 that role is already taken or
//! the room already has its answer; 4410 the phone left without answering; 4429 too many
//! rooms (legacy rooms only; `POST /rooms` answers 429 or 503 instead).
//!
//! # Legacy rooms
//!
//! When `legacy_rooms` is on, `/ws/{id}` for an id the relay did not issue behaves as before
//! this protocol: the first socket waits, the second socket's first text frame is delivered to
//! it. There are no secrets, so whoever knows the id can answer. It exists only so clients that
//! predate `ks_join` keep working during a migration. The limits still apply, and an id that has
//! been answered cannot be used again until it expires. Off by default.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use axum::extract::{ConnectInfo, Path, State, WebSocketUpgrade};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;

/// Content-Security-Policy for everything the relay serves: scripts from this origin only.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
     style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; \
     frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const SECRET_BYTES: usize = 32;
const ROOM_ID_BYTES: usize = 16;
/// The largest body `POST /rooms` reads: `{"room":"<32 hex>"}` with room to spare.
const MAX_ROOM_REQUEST_BYTES: usize = 128;

/// Close codes the relay sends. See the crate docs.
pub mod close {
    pub const DELIVERED: u16 = 1000;
    pub const TOO_BIG: u16 = 1009;
    pub const BAD_JOIN: u16 = 4400;
    pub const WRONG_SECRET: u16 = 4401;
    pub const NO_ROOM: u16 = 4404;
    pub const TIMED_OUT: u16 = 4408;
    pub const TAKEN: u16 = 4409;
    pub const NO_ANSWER: u16 = 4410;
    pub const TOO_MANY_ROOMS: u16 = 4429;
}

/// Relay settings. `Default` is the safe configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Address to listen on (used by the binary).
    pub bind: SocketAddr,
    /// Origins allowed to call the relay from a browser, e.g. `https://desk.example.com`.
    /// Empty means no origin is allowed. There is no wildcard.
    pub allowed_origins: Vec<String>,
    /// How long a room lives from creation.
    pub room_ttl: Duration,
    /// Live rooms one IP address may hold at once.
    pub max_rooms_per_ip: usize,
    /// Live rooms the relay holds in total.
    pub max_rooms: usize,
    /// Largest WebSocket message accepted, in bytes.
    pub max_message_bytes: usize,
    /// How long a socket may wait before sending what the protocol expects of it next.
    pub idle_timeout: Duration,
    /// Serve the pre-`ks_join` protocol for ids the relay did not issue.
    pub legacy_rooms: bool,
    /// Folder served at `/`.
    pub static_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            bind: SocketAddr::from(([0, 0, 0, 0], 4500)),
            allowed_origins: Vec::new(),
            room_ttl: Duration::from_secs(300),
            max_rooms_per_ip: 8,
            max_rooms: 10_000,
            max_message_bytes: 64 * 1024,
            idle_timeout: Duration::from_secs(30),
            legacy_rooms: false,
            static_dir: PathBuf::from("static"),
        }
    }
}

/// A setting that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Reads `KEYSTONE_RELAY_*` environment variables over the defaults.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Reads settings through `get` (a variable name to its value) over the defaults:
    /// `KEYSTONE_RELAY_BIND`, `_ALLOWED_ORIGINS` (comma-separated), `_ROOM_TTL_SECS`,
    /// `_MAX_ROOMS_PER_IP`, `_MAX_ROOMS`, `_MAX_MESSAGE_BYTES`, `_IDLE_TIMEOUT_SECS`,
    /// `_LEGACY_ROOMS` (`true`/`false`), `_STATIC_DIR`.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mut c = Config::default();
        let var = |name: &str| get(&format!("KEYSTONE_RELAY_{name}"));
        if let Some(v) = var("BIND") {
            c.bind = v
                .trim()
                .parse()
                .map_err(|_| ConfigError(format!("KEYSTONE_RELAY_BIND: not an address: {v}")))?;
        }
        if let Some(v) = var("ALLOWED_ORIGINS") {
            c.allowed_origins = v
                .split(',')
                .map(str::trim)
                .filter(|o| !o.is_empty())
                .map(|o| check_origin(o).map(|()| o.to_string()))
                .collect::<Result<_, _>>()?;
        }
        if let Some(v) = var("ROOM_TTL_SECS") {
            c.room_ttl = Duration::from_secs(positive("ROOM_TTL_SECS", &v)? as u64);
        }
        if let Some(v) = var("MAX_ROOMS_PER_IP") {
            c.max_rooms_per_ip = positive("MAX_ROOMS_PER_IP", &v)?;
        }
        if let Some(v) = var("MAX_ROOMS") {
            c.max_rooms = positive("MAX_ROOMS", &v)?;
        }
        if let Some(v) = var("MAX_MESSAGE_BYTES") {
            c.max_message_bytes = positive("MAX_MESSAGE_BYTES", &v)?;
        }
        if let Some(v) = var("IDLE_TIMEOUT_SECS") {
            c.idle_timeout = Duration::from_secs(positive("IDLE_TIMEOUT_SECS", &v)? as u64);
        }
        if let Some(v) = var("LEGACY_ROOMS") {
            c.legacy_rooms = match v.trim() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(ConfigError(format!(
                        "KEYSTONE_RELAY_LEGACY_ROOMS: expected true or false, got {v}"
                    )))
                }
            };
        }
        if let Some(v) = var("STATIC_DIR") {
            c.static_dir = PathBuf::from(v);
        }
        Ok(c)
    }
}

fn positive(name: &str, v: &str) -> Result<usize, ConfigError> {
    match v.trim().parse::<usize>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(ConfigError(format!(
            "KEYSTONE_RELAY_{name}: expected a whole number above 0, got {v}"
        ))),
    }
}

/// `scheme://host[:port]` and nothing else: no wildcard, no path.
fn check_origin(o: &str) -> Result<(), ConfigError> {
    let rest = o
        .strip_prefix("https://")
        .or_else(|| o.strip_prefix("http://"));
    let ok = match rest {
        Some(host) => {
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        }
        None => false,
    };
    if ok && HeaderValue::from_str(o).is_ok() {
        Ok(())
    } else {
        Err(ConfigError(format!(
            "KEYSTONE_RELAY_ALLOWED_ORIGINS: not an origin (scheme://host[:port]): {o}"
        )))
    }
}

struct Room {
    ip: IpAddr,
    expires: Instant,
    desktop_secret: [u8; SECRET_BYTES],
    phone_secret: [u8; SECRET_BYTES],
    /// Taken by the phone when it joins; `None` once a phone has joined.
    answer_tx: Option<oneshot::Sender<String>>,
    /// Taken by the desktop when it joins; `None` once a desktop has joined.
    answer_rx: Option<oneshot::Receiver<String>>,
    /// The desktop asked for this id. Such a room stays until it expires, even when it is
    /// finished, so its id is refused meanwhile.
    asked: bool,
}

enum LegacyRoom {
    Waiting {
        ip: IpAddr,
        expires: Instant,
        tx: oneshot::Sender<String>,
    },
    /// Answered, or being answered: refused until it expires.
    Used { expires: Instant },
}

impl LegacyRoom {
    fn expires(&self) -> Instant {
        match self {
            LegacyRoom::Waiting { expires, .. } | LegacyRoom::Used { expires } => *expires,
        }
    }
}

#[derive(Default)]
struct Rooms {
    rooms: HashMap<String, Room>,
    legacy: HashMap<String, LegacyRoom>,
}

impl Rooms {
    fn purge(&mut self, now: Instant) {
        self.rooms.retain(|_, r| r.expires > now);
        self.legacy.retain(|_, r| r.expires() > now);
    }

    fn held_by(&self, ip: IpAddr) -> usize {
        let rooms = self.rooms.values().filter(|r| r.ip == ip).count();
        let legacy = self
            .legacy
            .values()
            .filter(|r| matches!(r, LegacyRoom::Waiting { ip: i, .. } if *i == ip))
            .count();
        rooms + legacy
    }

    /// Whether `id` names anything that has not expired: a room, live or finished, or a
    /// legacy room, waiting or used. Call after `purge`.
    fn holds(&self, id: &str) -> bool {
        self.rooms.contains_key(id) || self.legacy.contains_key(id)
    }

    fn total(&self) -> usize {
        self.rooms.len() + self.legacy.len()
    }

    fn live_room(&mut self, id: &str, now: Instant) -> Option<&mut Room> {
        if self.rooms.get(id).is_some_and(|r| r.expires <= now) {
            self.rooms.remove(id);
        }
        self.rooms.get_mut(id)
    }
}

struct Relay {
    config: Config,
    rooms: Mutex<Rooms>,
}

impl Relay {
    /// The room table. A panic elsewhere while holding the lock leaves it consistent
    /// (every update is a single map operation), so a poisoned lock is still usable.
    fn rooms(&self) -> MutexGuard<'_, Rooms> {
        self.rooms.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The relay's routes, for a server that provides `ConnectInfo<SocketAddr>`.
fn router(relay: Arc<Relay>) -> Router {
    let origins: Vec<HeaderValue> = relay
        .config
        .allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE]);
    Router::new()
        .route("/rooms", post(create_room))
        .route("/ws/{room}", get(ws_handler))
        .fallback_service(ServeDir::new(&relay.config.static_dir))
        .layer(cors)
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .with_state(relay)
}

/// Serves the relay on `listener` until the listener fails. `config.bind` is not used here.
pub async fn serve(listener: tokio::net::TcpListener, config: Config) -> std::io::Result<()> {
    let relay = Arc::new(Relay {
        config,
        rooms: Mutex::default(),
    });
    tokio::spawn(sweep(Arc::downgrade(&relay)));
    axum::serve(
        listener,
        router(relay).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

/// Drops expired rooms now and then, so memory does not wait for the next `POST /rooms`.
async fn sweep(relay: Weak<Relay>) {
    loop {
        let every = match relay.upgrade() {
            Some(r) => {
                r.rooms().purge(Instant::now());
                r.config
                    .room_ttl
                    .clamp(Duration::from_millis(50), Duration::from_secs(1))
            }
            None => return,
        };
        tokio::time::sleep(every).await;
    }
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).ok()?;
    Some(b)
}

/// The body of a `POST /rooms` that asks for an id. Nothing else may be in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoomRequest {
    room: String,
}

/// An id a desktop may ask for: exactly what the relay would have made up itself.
fn valid_requested_id(id: &str) -> bool {
    id.len() == ROOM_ID_BYTES * 2 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The id `POST /rooms` asks for: `Ok(None)` for no body, `Err` for a body that is not
/// exactly `{"room": <32 lowercase hex>}` or is too big to be.
async fn requested_id(body: Body) -> Result<Option<String>, ()> {
    let bytes = axum::body::to_bytes(body, MAX_ROOM_REQUEST_BYTES)
        .await
        .map_err(|_| ())?;
    if bytes.is_empty() {
        return Ok(None);
    }
    // An object and nothing else: serde would also read a struct from an array.
    if bytes.first() != Some(&b'{') {
        return Err(());
    }
    let asked: RoomRequest = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if valid_requested_id(&asked.room) {
        Ok(Some(asked.room))
    } else {
        Err(())
    }
}

async fn create_room(
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Body,
) -> Response {
    let Ok(asked) = requested_id(body).await else {
        return (StatusCode::BAD_REQUEST, "bad room request").into_response();
    };
    let (Some(desktop_secret), Some(phone_secret)) =
        (random::<SECRET_BYTES>(), random::<SECRET_BYTES>())
    else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let ip = peer.ip();
    let now = Instant::now();
    let cfg = &relay.config;
    let mut rooms = relay.rooms();
    rooms.purge(now);
    if rooms.held_by(ip) >= cfg.max_rooms_per_ip {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many rooms from this address",
        )
            .into_response();
    }
    if rooms.total() >= cfg.max_rooms {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay is full").into_response();
    }
    // Checked after the limits, so a caller over its limit learns nothing about which ids
    // are in use.
    let was_asked = asked.is_some();
    let id = match asked {
        Some(id) if rooms.holds(&id) => {
            return (StatusCode::CONFLICT, "room id is in use").into_response();
        }
        Some(id) => id,
        None => loop {
            let Some(bytes) = random::<ROOM_ID_BYTES>() else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let id = hex::encode(bytes);
            if !rooms.holds(&id) {
                break id;
            }
        },
    };
    let (tx, rx) = oneshot::channel();
    rooms.rooms.insert(
        id.clone(),
        Room {
            ip,
            expires: now + cfg.room_ttl,
            desktop_secret,
            phone_secret,
            answer_tx: Some(tx),
            answer_rx: Some(rx),
            asked: was_asked,
        },
    );
    drop(rooms);
    let body = serde_json::json!({
        "room": id,
        "desktop_secret": hex::encode(desktop_secret),
        "phone_secret": hex::encode(phone_secret),
        "expires_in": cfg.room_ttl.as_secs_f64().ceil() as u64,
    });
    (StatusCode::CREATED, Json(body)).into_response()
}

/// Room ids: what the clients already accept as a channel.
fn valid_room_id(id: &str) -> bool {
    (8..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    Path(id): Path<String>,
    State(relay): State<Arc<Relay>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !valid_room_id(&id) {
        return (StatusCode::BAD_REQUEST, "bad room id").into_response();
    }
    let max = relay.config.max_message_bytes;
    ws.max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| handle_socket(socket, id, relay, peer.ip()))
}

async fn handle_socket(socket: WebSocket, id: String, relay: Arc<Relay>, ip: IpAddr) {
    let issued = relay.rooms().live_room(&id, Instant::now()).is_some();
    if issued {
        joined_room(socket, id, relay).await;
    } else if relay.config.legacy_rooms {
        legacy_room(socket, id, relay, ip).await;
    } else {
        shut(socket, close::NO_ROOM, "no such room").await;
    }
}

async fn shut(mut socket: WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    let _ = socket.send(Message::Close(Some(frame))).await;
}

/// The next text frame before `deadline`, or the close to send instead (`None`: just drop).
async fn next_text(
    socket: &mut WebSocket,
    deadline: Instant,
) -> Result<String, Option<(u16, &'static str)>> {
    loop {
        match tokio::time::timeout_at(deadline, socket.recv()).await {
            Err(_) => return Err(Some((close::TIMED_OUT, "idle"))),
            Ok(Some(Ok(Message::Text(t)))) => return Ok(t.to_string()),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            Ok(Some(Ok(Message::Binary(_)))) => {
                return Err(Some((close::BAD_JOIN, "text frames only")))
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => return Err(None),
            // Over the size limit, or a broken frame.
            Ok(Some(Err(_))) => return Err(Some((close::TOO_BIG, "message refused"))),
        }
    }
}

#[derive(Deserialize)]
struct Join {
    #[serde(rename = "type")]
    kind: String,
    role: String,
    secret: String,
}

enum Role {
    Desktop,
    Phone,
}

fn parse_join(text: &str) -> Option<(Role, String)> {
    let j: Join = serde_json::from_str(text).ok()?;
    if j.kind != "ks_join" {
        return None;
    }
    let role = match j.role.as_str() {
        "desktop" => Role::Desktop,
        "phone" => Role::Phone,
        _ => return None,
    };
    Some((role, j.secret))
}

fn secret_matches(given: &str, expected: &[u8; SECRET_BYTES]) -> bool {
    let mut b = [0u8; SECRET_BYTES];
    if hex::decode_to_slice(given, &mut b).is_err() {
        return false;
    }
    b.ct_eq(expected).into()
}

enum Claim {
    Desktop(oneshot::Receiver<String>, Instant),
    Phone(oneshot::Sender<String>),
}

async fn joined_room(mut socket: WebSocket, id: String, relay: Arc<Relay>) {
    let deadline = Instant::now() + relay.config.idle_timeout;
    let text = match next_text(&mut socket, deadline).await {
        Ok(t) => t,
        Err(Some((code, why))) => return shut(socket, code, why).await,
        Err(None) => return,
    };
    let Some((role, secret)) = parse_join(&text) else {
        return shut(socket, close::BAD_JOIN, "expected ks_join").await;
    };

    let claim = {
        let mut rooms = relay.rooms();
        match rooms.live_room(&id, Instant::now()) {
            None => Err((close::NO_ROOM, "no such room")),
            Some(room) => claim_role(room, role, &secret),
        }
    };
    match claim {
        Err((code, why)) => shut(socket, code, why).await,
        Ok(Claim::Phone(tx)) => answer(socket, tx, &relay).await,
        Ok(Claim::Desktop(rx, expires)) => {
            wait_for_answer(socket, rx, expires).await;
            // An id the desktop asked for stays taken until it expires; expiry removes it.
            let mut rooms = relay.rooms();
            if rooms.rooms.get(&id).is_some_and(|r| !r.asked) {
                rooms.rooms.remove(&id);
            }
        }
    }
}

/// Checks the secret for `role`, then takes that role's end of the room: once only.
fn claim_role(room: &mut Room, role: Role, secret: &str) -> Result<Claim, (u16, &'static str)> {
    let expected = match role {
        Role::Desktop => &room.desktop_secret,
        Role::Phone => &room.phone_secret,
    };
    if !secret_matches(secret, expected) {
        Err((close::WRONG_SECRET, "wrong secret"))
    } else {
        match role {
            Role::Desktop => room
                .answer_rx
                .take()
                .map(|rx| Claim::Desktop(rx, room.expires)),
            Role::Phone => room.answer_tx.take().map(Claim::Phone),
        }
        .ok_or((close::TAKEN, "role already taken"))
    }
}

/// The answering side: one text frame, within the idle timeout, goes to `tx`.
async fn answer(mut socket: WebSocket, tx: oneshot::Sender<String>, relay: &Relay) {
    let deadline = Instant::now() + relay.config.idle_timeout;
    match next_text(&mut socket, deadline).await {
        Ok(text) => {
            // The desktop may already have gone; the answer is accepted either way.
            let _ = tx.send(text);
            shut(socket, close::DELIVERED, "delivered").await;
        }
        Err(Some((code, why))) => shut(socket, code, why).await,
        Err(None) => {}
    }
}

/// The waiting side: deliver the answer, or say why none is coming.
async fn wait_for_answer(
    mut socket: WebSocket,
    mut rx: oneshot::Receiver<String>,
    expires: Instant,
) {
    loop {
        tokio::select! {
            answer = &mut rx => {
                match answer {
                    Ok(text) => {
                        if socket.send(Message::Text(text.into())).await.is_ok() {
                            shut(socket, close::DELIVERED, "delivered").await;
                        }
                    }
                    // Expiry drops the room, and with it an unclaimed sender: that is a timeout,
                    // not a phone that left.
                    Err(_) if Instant::now() >= expires => {
                        shut(socket, close::TIMED_OUT, "room expired").await
                    }
                    Err(_) => shut(socket, close::NO_ANSWER, "phone left without answering").await,
                }
                return;
            }
            () = tokio::time::sleep_until(expires) => {
                return shut(socket, close::TIMED_OUT, "room expired").await;
            }
            msg = socket.recv() => match msg {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(_)) => return shut(socket, close::BAD_JOIN, "nothing to send here").await,
            },
        }
    }
}

enum LegacyClaim {
    Wait(oneshot::Receiver<String>, Instant),
    Answer(oneshot::Sender<String>),
}

async fn legacy_room(socket: WebSocket, id: String, relay: Arc<Relay>, ip: IpAddr) {
    let now = Instant::now();
    let cfg = &relay.config;
    let claim = {
        let mut rooms = relay.rooms();
        rooms.purge(now);
        match rooms.legacy.remove(&id) {
            None => {
                if rooms.held_by(ip) >= cfg.max_rooms_per_ip || rooms.total() >= cfg.max_rooms {
                    Err((close::TOO_MANY_ROOMS, "too many rooms"))
                } else {
                    let (tx, rx) = oneshot::channel();
                    let expires = now + cfg.room_ttl;
                    rooms
                        .legacy
                        .insert(id.clone(), LegacyRoom::Waiting { ip, expires, tx });
                    Ok(LegacyClaim::Wait(rx, expires))
                }
            }
            Some(LegacyRoom::Waiting { expires, tx, .. }) => {
                rooms
                    .legacy
                    .insert(id.clone(), LegacyRoom::Used { expires });
                Ok(LegacyClaim::Answer(tx))
            }
            Some(used @ LegacyRoom::Used { .. }) => {
                rooms.legacy.insert(id.clone(), used);
                Err((close::TAKEN, "room already answered"))
            }
        }
    };
    match claim {
        Err((code, why)) => shut(socket, code, why).await,
        Ok(LegacyClaim::Answer(tx)) => answer(socket, tx, &relay).await,
        Ok(LegacyClaim::Wait(rx, expires)) => {
            wait_for_answer(socket, rx, expires).await;
            // Never answered: free the id. Answered: keep it refused until it expires.
            let mut rooms = relay.rooms();
            if matches!(rooms.legacy.get(&id), Some(LegacyRoom::Waiting { .. })) {
                rooms.legacy.remove(&id);
            }
        }
    }
}
