//! Test harness: a few Keystone nodes in one process, talking over loopback.
//!
//! Each [`TestNode`] is a real swarm from `build_swarm_with_keypair`, driven by its own task.
//! A test sends it [`Command`]s and awaits the [`Event`]s it reports, each with a timeout, so
//! nothing here sleeps to let something happen.
//!
//! What keeps a test on this machine:
//! - a node listens on `127.0.0.1` only, on a port the system picks;
//! - a node dials, and tells Kademlia about, loopback addresses only ([`is_local`]);
//! - there is no bootstrap node;
//! - keys are generated in memory and never written;
//! - files live in a [`TempDir`] that is removed when the test ends.
//!
//! One thing does leave the machine. The swarm always runs mDNS, and mDNS announces on the
//! local network, not on loopback. Every node here therefore sends multicast packets that
//! carry its peer id and its loopback addresses. Nothing connects as a result of them.
//!
//! The node logic (announce, look up, fetch in chunks, resume) lives in `src/bin/node.rs`,
//! which cannot be driven from a test. The loop below does the same steps with the same
//! library calls, and checks every reply against the request that caused it.

#![allow(dead_code)]

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use keystone_core::{
    content::{ContentRecord, ContentStore, content_dht_key, validate_hash},
    identity::Identity,
    network::keypair_from_identity,
    network::{KeystoneBehaviour, KeystoneBehaviourEvent, build_swarm_with_keypair},
    protocol::{ChunkRequest, ChunkResponse, ContentRequest, ContentResponse},
};
use libp2p::{
    Multiaddr, PeerId, Swarm, dcutr, identify, kad, mdns,
    multiaddr::Protocol,
    relay,
    request_response::{self, OutboundRequestId},
    swarm::SwarmEvent,
};
use tokio::{
    sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};

/// How long one awaited step may take before the test fails.
pub const STEP: Duration = Duration::from_secs(20);
/// How long one whole scenario may take.
pub const SCENARIO: Duration = Duration::from_secs(90);

/// Run a scenario under one overall deadline.
pub async fn scenario<F: Future<Output = ()>>(body: F) {
    timeout(SCENARIO, body)
        .await
        .expect("the scenario ran past its deadline");
}

/// True for an address that starts on this machine: loopback, or a relay circuit through a
/// loopback relay.
pub fn is_local(addr: &Multiaddr) -> bool {
    match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => ip.is_loopback(),
        Some(Protocol::Ip6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

/// Bytes that differ from one position to the next and from one `seed` to the next.
pub fn test_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8) ^ seed)
        .collect()
}

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// A directory under the system temp dir, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Arc<Self> {
        let name = format!(
            "keystone-harness-{}-{}-{:08x}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed),
            rand::random::<u32>()
        );
        let path = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&path).expect("create the temp dir");
        Arc::new(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How a node is set up. `Default` is an honest node with a TCP listener on loopback.
pub struct NodeConfig {
    /// Listen on `127.0.0.1` over TCP. A node without a listener can still dial out and can
    /// still be reached through a relay.
    pub listen: bool,
    /// Reuse a key, to bring the same node back after a kill.
    pub identity: Option<Identity>,
    /// Reuse a content directory, to bring the same node back after a kill.
    pub dir: Option<Arc<TempDir>>,
    /// Serve this chunk index with one byte flipped: a peer that sends bad data.
    pub corrupt_chunk: Option<u64>,
    /// Stop dead once this many chunks have been written: a crash in the middle of a fetch.
    pub crash_after_chunks: Option<usize>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            listen: true,
            identity: None,
            dir: None,
            corrupt_chunk: None,
            crash_after_chunks: None,
        }
    }
}

/// What a test asks a node to do. The outcome comes back as an [`Event`].
#[derive(Debug)]
pub enum Command {
    /// Dial a loopback address.
    Dial(Multiaddr),
    /// Listen on an address: used for a relay circuit.
    Listen(Multiaddr),
    /// Tell the swarm it can be reached at this address. A relay needs one to hand out.
    ExternalAddress(Multiaddr),
    /// Store the bytes and announce them on the DHT.
    Publish(Vec<u8>),
    /// Ask the DHT who published a hash.
    Lookup(String),
    /// Fetch a file from a peer in chunks, resuming if part of it is already here.
    Fetch { hash: String, from: PeerId },
    /// Fetch a file from a peer in one message.
    FetchWhole { hash: String, from: PeerId },
}

/// What a node reports back.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Listening(Multiaddr),
    Connected {
        peer: PeerId,
        relayed: bool,
    },
    Disconnected {
        peer: PeerId,
        relayed: bool,
    },
    DialFailed {
        peer: Option<PeerId>,
        error: String,
    },
    MdnsDiscovered {
        peer: PeerId,
        addr: Multiaddr,
    },
    Identified(PeerId),
    Published(String),
    PublishFailed {
        hash: String,
        error: String,
    },
    ProviderFound {
        hash: String,
        peer: PeerId,
    },
    ProviderNotFound(String),
    /// This node answered a chunk request. `found` is false when it had nothing to send.
    ChunkServed {
        peer: PeerId,
        hash: String,
        index: u64,
        found: bool,
    },
    /// This node answered a whole-file request.
    WholeServed {
        peer: PeerId,
        hash: String,
        found: bool,
    },
    ChunkStored {
        hash: String,
        index: u64,
    },
    FetchComplete(String),
    FetchFailed {
        hash: String,
        reason: FetchFailure,
    },
    ReservationAccepted {
        relay: PeerId,
    },
    CircuitOpened {
        src: PeerId,
        dst: PeerId,
    },
    DirectUpgrade {
        peer: PeerId,
        error: Option<String>,
    },
    /// The node stopped itself, as `crash_after_chunks` told it to.
    Crashed,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FetchFailure {
    /// The peer said it does not have the file or the chunk.
    NotFound,
    /// The bytes did not hash to what was asked for. Nothing of the file is kept.
    HashMismatch,
    /// The reply was not an answer to the request, or its sizes were refused.
    BadReply(String),
    /// The request never got an answer.
    Network(String),
}

/// A running node, and the test's handle on it.
pub struct TestNode {
    pub peer_id: PeerId,
    identity: Identity,
    dir: Arc<TempDir>,
    listen_addr: Option<Multiaddr>,
    commands: UnboundedSender<Command>,
    events: UnboundedReceiver<Event>,
    /// Events received while waiting for a different one, oldest first.
    seen: Vec<Event>,
    task: JoinHandle<()>,
}

/// What is left of a node after [`TestNode::kill`]: enough to start it again.
pub struct Remains {
    pub identity: Identity,
    pub dir: Arc<TempDir>,
}

impl TestNode {
    pub async fn start() -> Self {
        Self::start_with(NodeConfig::default()).await
    }

    pub async fn start_with(config: NodeConfig) -> Self {
        let identity = config.identity.unwrap_or_else(Identity::generate);
        let dir = config.dir.unwrap_or_else(TempDir::new);
        let keypair = keypair_from_identity(&identity).expect("identity to libp2p keypair");
        let agent = format!("keystone/1.0/{}", identity.public_key_hex());
        let mut swarm = build_swarm_with_keypair(keypair, &agent).expect("build the swarm");
        swarm.behaviour_mut().kad.set_mode(Some(kad::Mode::Server));
        let peer_id = *swarm.local_peer_id();
        if config.listen {
            swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("a multiaddr"))
                .expect("listen on loopback");
        }

        let (commands, command_rx) = unbounded_channel();
        let (event_tx, events) = unbounded_channel();
        let runner = Runner {
            swarm,
            store: ContentStore::new(dir.path()).expect("open the content store"),
            dir: dir.path().to_path_buf(),
            events: event_tx,
            corrupt_chunk: config.corrupt_chunk,
            crash_after_chunks: config.crash_after_chunks,
            chunks_stored: 0,
            mdns_seen: HashSet::new(),
            publishing: HashMap::new(),
            lookups: HashMap::new(),
            chunk_requests: HashMap::new(),
            whole_requests: HashMap::new(),
            fetches: HashMap::new(),
        };
        let task = tokio::spawn(runner.run(command_rx));

        let mut node = Self {
            peer_id,
            identity,
            dir,
            listen_addr: None,
            commands,
            events,
            seen: Vec::new(),
            task,
        };
        if config.listen {
            let addr = node
                .expect("its listen address", |e| match e {
                    Event::Listening(a) => Some(a.clone()),
                    _ => None,
                })
                .await;
            node.listen_addr = Some(addr);
        }
        node
    }

    /// The loopback address this node listens on, without its peer id.
    pub fn listen_addr(&self) -> Multiaddr {
        self.listen_addr
            .clone()
            .expect("this node was started without a listener")
    }

    /// The loopback address to dial this node on, ending in its peer id.
    pub fn addr(&self) -> Multiaddr {
        self.listen_addr().with(Protocol::P2p(self.peer_id))
    }

    /// The address that reaches `target` through this node acting as a relay.
    pub fn circuit_to(&self, target: PeerId) -> Multiaddr {
        self.circuit().with(Protocol::P2p(target))
    }

    /// The address another node listens on to be reachable through this one.
    pub fn circuit(&self) -> Multiaddr {
        self.addr().with(Protocol::P2pCircuit)
    }

    /// A second handle on this node's files, for checking what is on disk.
    pub fn store(&self) -> ContentStore {
        ContentStore::new(self.dir.path()).expect("open the content store")
    }

    pub fn send(&self, command: Command) {
        self.commands
            .send(command)
            .expect("the node is no longer running");
    }

    /// Wait for the first event `pick` accepts, and take it. Events it passes over are kept
    /// for later calls. Panics after [`STEP`], naming `what` and what did arrive.
    pub async fn expect<T>(&mut self, what: &str, mut pick: impl FnMut(&Event) -> Option<T>) -> T {
        for i in 0..self.seen.len() {
            if let Some(found) = pick(&self.seen[i]) {
                self.seen.remove(i);
                return found;
            }
        }
        let deadline = Instant::now() + STEP;
        loop {
            match timeout_at(deadline, self.events.recv()).await {
                Ok(Some(event)) => match pick(&event) {
                    Some(found) => return found,
                    None => self.seen.push(event),
                },
                Ok(None) => panic!(
                    "node {} stopped while the test waited for {what}; it had reported {:#?}",
                    self.peer_id, self.seen
                ),
                Err(_) => panic!(
                    "node {} did not report {what} within {STEP:?}; it had reported {:#?}",
                    self.peer_id, self.seen
                ),
            }
        }
    }

    /// Wait for one exact event.
    pub async fn expect_event(&mut self, wanted: Event) {
        let what = format!("{wanted:?}");
        self.expect(&what, |e| (*e == wanted).then_some(())).await
    }

    /// Take every event reported so far that no `expect` has taken.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut all = std::mem::take(&mut self.seen);
        while let Ok(event) = self.events.try_recv() {
            all.push(event);
        }
        all
    }

    /// Dial `other` directly and wait until both ends have identified each other, which is
    /// when each has the other in its DHT routing table.
    pub async fn connect(&mut self, other: &mut TestNode) {
        self.send(Command::Dial(other.addr()));
        self.expect_identified(other.peer_id).await;
        other.expect_identified(self.peer_id).await;
    }

    pub async fn expect_identified(&mut self, peer: PeerId) {
        self.expect_event(Event::Identified(peer)).await
    }

    /// Wait for a connection to `peer` of the given kind.
    pub async fn expect_connected(&mut self, peer: PeerId, relayed: bool) {
        self.expect_event(Event::Connected { peer, relayed }).await
    }

    /// Publish and wait for the DHT to accept the announcement. Returns the hash.
    pub async fn publish(&mut self, bytes: &[u8]) -> String {
        self.send(Command::Publish(bytes.to_vec()));
        self.expect("the announcement to be stored", |e| match e {
            Event::Published(hash) => Some(hash.clone()),
            Event::PublishFailed { hash, error } => {
                panic!("publishing {hash} failed: {error}")
            }
            _ => None,
        })
        .await
    }

    /// Ask the DHT for the publisher of `hash`.
    pub async fn lookup(&mut self, hash: &str) -> Option<PeerId> {
        self.send(Command::Lookup(hash.to_string()));
        self.expect("an answer from the DHT", |e| match e {
            Event::ProviderFound { hash: h, peer } if h == hash => Some(Some(*peer)),
            Event::ProviderNotFound(h) if h == hash => Some(None),
            _ => None,
        })
        .await
    }

    /// Fetch in chunks and wait for the outcome.
    pub async fn fetch(&mut self, hash: &str, from: PeerId) -> Result<(), FetchFailure> {
        self.send(Command::Fetch {
            hash: hash.to_string(),
            from,
        });
        self.fetch_outcome(hash).await
    }

    /// Fetch in one message and wait for the outcome.
    pub async fn fetch_whole(&mut self, hash: &str, from: PeerId) -> Result<(), FetchFailure> {
        self.send(Command::FetchWhole {
            hash: hash.to_string(),
            from,
        });
        self.fetch_outcome(hash).await
    }

    pub async fn fetch_outcome(&mut self, hash: &str) -> Result<(), FetchFailure> {
        self.expect("the fetch to end", |e| match e {
            Event::FetchComplete(h) if h == hash => Some(Ok(())),
            Event::FetchFailed { hash: h, reason } if h == hash => Some(Err(reason.clone())),
            _ => None,
        })
        .await
    }

    /// Stop the node where it stands, as a killed process would: no goodbye, connections
    /// dropped, files left as they are.
    pub async fn kill(self) -> Remains {
        self.task.abort();
        match timeout(STEP, self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) if e.is_cancelled() => {}
            Ok(Err(e)) => panic!("the node's task failed: {e}"),
            Err(_) => panic!("the node's task did not stop within {STEP:?}"),
        }
        Remains {
            identity: self.identity,
            dir: self.dir,
        }
    }
}

/// A chunked fetch in progress. `record` is unknown until the first reply gives the sizes.
struct Fetch {
    from: PeerId,
    record: Option<ContentRecord>,
}

struct Runner {
    swarm: Swarm<KeystoneBehaviour>,
    store: ContentStore,
    dir: PathBuf,
    events: UnboundedSender<Event>,
    corrupt_chunk: Option<u64>,
    crash_after_chunks: Option<usize>,
    chunks_stored: usize,
    mdns_seen: HashSet<PeerId>,
    publishing: HashMap<kad::QueryId, String>,
    lookups: HashMap<kad::QueryId, String>,
    chunk_requests: HashMap<OutboundRequestId, (String, u64)>,
    whole_requests: HashMap<OutboundRequestId, String>,
    fetches: HashMap<String, Fetch>,
}

impl Runner {
    async fn run(mut self, mut commands: UnboundedReceiver<Command>) {
        loop {
            tokio::select! {
                // Commands first, so one sent before a peer acts is in effect when it does.
                biased;
                command = commands.recv() => match command {
                    Some(command) => self.on_command(command),
                    // The test dropped its handle.
                    None => return,
                },
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
            }
            if self
                .crash_after_chunks
                .is_some_and(|limit| self.chunks_stored >= limit)
            {
                self.report(Event::Crashed);
                return;
            }
        }
    }

    fn report(&self, event: Event) {
        // The test may have stopped listening; that is not this node's problem.
        let _ = self.events.send(event);
    }

    fn on_command(&mut self, command: Command) {
        match command {
            Command::Dial(addr) => {
                assert!(is_local(&addr), "the harness only dials loopback: {addr}");
                if let Err(e) = self.swarm.dial(addr) {
                    self.report(Event::DialFailed {
                        peer: None,
                        error: e.to_string(),
                    });
                }
            }
            Command::Listen(addr) => {
                assert!(
                    is_local(&addr),
                    "the harness only listens on loopback: {addr}"
                );
                self.swarm.listen_on(addr).expect("listen");
            }
            Command::ExternalAddress(addr) => {
                assert!(is_local(&addr), "not a loopback address: {addr}");
                self.swarm.add_external_address(addr);
            }
            Command::Publish(bytes) => {
                let hash = self.store.store(&bytes).expect("store the bytes");
                let record = kad::Record::new(
                    kad::RecordKey::new(&content_dht_key(&hash)),
                    self.swarm.local_peer_id().to_bytes(),
                );
                match self
                    .swarm
                    .behaviour_mut()
                    .kad
                    .put_record(record, kad::Quorum::One)
                {
                    Ok(query) => {
                        self.publishing.insert(query, hash);
                    }
                    Err(e) => self.report(Event::PublishFailed {
                        hash,
                        error: format!("{e:?}"),
                    }),
                }
            }
            Command::Lookup(hash) => {
                let key = kad::RecordKey::new(&content_dht_key(&hash));
                let query = self.swarm.behaviour_mut().kad.get_record(key);
                self.lookups.insert(query, hash);
            }
            Command::Fetch { hash, from } => self.start_fetch(hash, from),
            Command::FetchWhole { hash, from } => {
                let request = ContentRequest { hash: hash.clone() };
                let id = self
                    .swarm
                    .behaviour_mut()
                    .content
                    .send_request(&from, request);
                self.whole_requests.insert(id, hash);
            }
        }
    }

    fn request_chunk(&mut self, hash: &str, index: u64, from: PeerId) {
        let request = ChunkRequest {
            hash: hash.to_string(),
            chunk_index: index,
        };
        let id = self
            .swarm
            .behaviour_mut()
            .chunks
            .send_request(&from, request);
        self.chunk_requests.insert(id, (hash.to_string(), index));
    }

    /// With part of the file already here, ask only for what is missing. Otherwise ask for
    /// chunk 0: its reply carries the sizes the rest depends on.
    fn start_fetch(&mut self, hash: String, from: PeerId) {
        if validate_hash(&hash).is_err() {
            return self.fail(&hash, FetchFailure::BadReply("not a hash".into()));
        }
        match self.store.load_meta(&hash) {
            Some(record) => {
                for index in record.pending_chunks() {
                    self.request_chunk(&hash, index, from);
                }
                self.fetches.insert(
                    hash,
                    Fetch {
                        from,
                        record: Some(record),
                    },
                );
            }
            None => {
                self.request_chunk(&hash, 0, from);
                self.fetches.insert(hash, Fetch { from, record: None });
            }
        }
    }

    /// End a fetch in failure and keep nothing of the file.
    fn fail(&mut self, hash: &str, reason: FetchFailure) {
        if self.fetches.remove(hash).is_some() {
            self.chunk_requests.retain(|_, (h, _)| h != hash);
        }
        self.report(Event::FetchFailed {
            hash: hash.to_string(),
            reason,
        });
    }

    fn discard(&self, hash: &str) {
        // `hash` was validated before any fetch state was created for it.
        let _ = std::fs::remove_file(self.dir.join(hash));
        let _ = std::fs::remove_file(self.dir.join(format!("{hash}.meta")));
    }

    fn on_chunk_reply(&mut self, id: OutboundRequestId, reply: ChunkResponse) {
        // A reply to a fetch that has since failed.
        let Some((hash, index)) = self.chunk_requests.remove(&id) else {
            return;
        };
        if !self.fetches.contains_key(&hash) {
            return;
        }
        if reply.hash != hash || reply.chunk_index != index {
            return self.fail(
                &hash,
                FetchFailure::BadReply("the reply names a different chunk".into()),
            );
        }
        let Some(data) = reply.data else {
            return self.fail(&hash, FetchFailure::NotFound);
        };

        let from = self.fetches[&hash].from;
        if self.fetches[&hash].record.is_none() {
            // `begin_fetch` checks the sizes the peer claims.
            let record = match self
                .store
                .begin_fetch(&hash, reply.total_size, reply.chunk_size)
            {
                Ok(record) => record,
                Err(e) => return self.fail(&hash, FetchFailure::BadReply(e.to_string())),
            };
            for other in record.pending_chunks() {
                if other != index {
                    self.request_chunk(&hash, other, from);
                }
            }
            if let Some(fetch) = self.fetches.get_mut(&hash) {
                fetch.record = Some(record);
            }
        }

        let Some(record) = self.fetches.get_mut(&hash).and_then(|f| f.record.as_mut()) else {
            return;
        };
        if let Err(e) = self.store.write_chunk(record, index, &data) {
            self.discard(&hash);
            return self.fail(&hash, FetchFailure::BadReply(e.to_string()));
        }
        let complete = record.is_complete();
        let verified = complete && self.store.verify_complete(record).unwrap_or(false);
        if verified {
            self.store.finish_fetch(record);
        }
        self.chunks_stored += 1;
        self.report(Event::ChunkStored {
            hash: hash.clone(),
            index,
        });

        if verified {
            self.fetches.remove(&hash);
            self.report(Event::FetchComplete(hash));
        } else if complete {
            self.discard(&hash);
            self.fail(&hash, FetchFailure::HashMismatch);
        }
    }

    fn on_swarm_event(&mut self, event: SwarmEvent<KeystoneBehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => self.report(Event::Listening(address)),
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => self.report(Event::Connected {
                peer: peer_id,
                relayed: endpoint.is_relayed(),
            }),
            SwarmEvent::ConnectionClosed {
                peer_id, endpoint, ..
            } => self.report(Event::Disconnected {
                peer: peer_id,
                relayed: endpoint.is_relayed(),
            }),
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                self.report(Event::DialFailed {
                    peer: peer_id,
                    error: error.to_string(),
                })
            }
            SwarmEvent::Behaviour(event) => self.on_behaviour_event(event),
            _ => {}
        }
    }

    fn on_behaviour_event(&mut self, event: KeystoneBehaviourEvent) {
        match event {
            KeystoneBehaviourEvent::Mdns(mdns::Event::Discovered(peers)) => {
                // One report per peer: mDNS repeats each peer once per network interface.
                for (peer, addr) in peers {
                    if self.mdns_seen.insert(peer) {
                        self.report(Event::MdnsDiscovered { peer, addr });
                    }
                }
            }

            KeystoneBehaviourEvent::Identify(identify::Event::Received { peer_id, info }) => {
                for addr in info.listen_addrs.into_iter().filter(is_local) {
                    self.swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                }
                self.report(Event::Identified(peer_id));
            }

            KeystoneBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                id,
                result,
                step,
                ..
            }) => match result {
                kad::QueryResult::PutRecord(result) => {
                    if let Some(hash) = self.publishing.remove(&id) {
                        self.report(match result {
                            Ok(_) => Event::Published(hash),
                            Err(e) => Event::PublishFailed {
                                hash,
                                error: format!("{e:?}"),
                            },
                        });
                    }
                }
                kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(found))) => {
                    // The first answer settles it; later ones for the same query are dropped.
                    if let Some(hash) = self.lookups.remove(&id) {
                        if let Some(mut query) = self.swarm.behaviour_mut().kad.query_mut(&id) {
                            query.finish();
                        }
                        self.report(match PeerId::from_bytes(&found.record.value) {
                            Ok(peer) => Event::ProviderFound { hash, peer },
                            Err(_) => Event::ProviderNotFound(hash),
                        });
                    }
                }
                kad::QueryResult::GetRecord(_) if step.last => {
                    if let Some(hash) = self.lookups.remove(&id) {
                        self.report(Event::ProviderNotFound(hash));
                    }
                }
                _ => {}
            },

            KeystoneBehaviourEvent::Chunks(request_response::Event::Message { peer, message }) => {
                match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        let ChunkRequest { hash, chunk_index } = request;
                        let served = self.store.serve_chunk(&hash, chunk_index);
                        let found = served.is_some();
                        let response = match served {
                            Some((mut data, total_size, chunk_size)) => {
                                if self.corrupt_chunk == Some(chunk_index)
                                    && let Some(byte) = data.first_mut()
                                {
                                    *byte ^= 0xff;
                                }
                                ChunkResponse {
                                    hash: hash.clone(),
                                    chunk_index,
                                    total_size,
                                    chunk_size,
                                    data: Some(data),
                                }
                            }
                            None => ChunkResponse {
                                hash: hash.clone(),
                                chunk_index,
                                total_size: 0,
                                chunk_size: 0,
                                data: None,
                            },
                        };
                        self.report(Event::ChunkServed {
                            peer,
                            hash,
                            index: chunk_index,
                            found,
                        });
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .chunks
                            .send_response(channel, response);
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => self.on_chunk_reply(request_id, response),
                }
            }
            KeystoneBehaviourEvent::Chunks(request_response::Event::OutboundFailure {
                request_id,
                error,
                ..
            }) => {
                if let Some((hash, _)) = self.chunk_requests.remove(&request_id) {
                    self.fail(&hash, FetchFailure::Network(error.to_string()));
                }
            }

            KeystoneBehaviourEvent::Content(request_response::Event::Message { peer, message }) => {
                match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        let data = self.store.get(&request.hash);
                        self.report(Event::WholeServed {
                            peer,
                            hash: request.hash,
                            found: data.is_some(),
                        });
                        let _ = self
                            .swarm
                            .behaviour_mut()
                            .content
                            .send_response(channel, ContentResponse { data });
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        let Some(hash) = self.whole_requests.remove(&request_id) else {
                            return;
                        };
                        let outcome = match response.data {
                            None => Err(FetchFailure::NotFound),
                            // Keep the bytes only if they are the file that was asked for.
                            Some(bytes) if hex::encode(blake3::hash(&bytes).as_bytes()) != hash => {
                                Err(FetchFailure::HashMismatch)
                            }
                            Some(bytes) => self
                                .store
                                .store(&bytes)
                                .map(|_| ())
                                .map_err(|e| FetchFailure::BadReply(e.to_string())),
                        };
                        self.report(match outcome {
                            Ok(()) => Event::FetchComplete(hash),
                            Err(reason) => Event::FetchFailed { hash, reason },
                        });
                    }
                }
            }
            KeystoneBehaviourEvent::Content(request_response::Event::OutboundFailure {
                request_id,
                error,
                ..
            }) => {
                if let Some(hash) = self.whole_requests.remove(&request_id) {
                    self.report(Event::FetchFailed {
                        hash,
                        reason: FetchFailure::Network(error.to_string()),
                    });
                }
            }

            KeystoneBehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                ..
            }) => self.report(Event::ReservationAccepted {
                relay: relay_peer_id,
            }),
            KeystoneBehaviourEvent::RelayServer(relay::Event::CircuitReqAccepted {
                src_peer_id,
                dst_peer_id,
            }) => self.report(Event::CircuitOpened {
                src: src_peer_id,
                dst: dst_peer_id,
            }),

            KeystoneBehaviourEvent::Dcutr(dcutr::Event {
                remote_peer_id,
                result,
            }) => self.report(Event::DirectUpgrade {
                peer: remote_peer_id,
                error: result.err().map(|e| e.to_string()),
            }),

            _ => {}
        }
    }
}
