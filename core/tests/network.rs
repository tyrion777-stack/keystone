//! Nodes talking to each other on loopback. The harness and its limits are in `harness/mod.rs`.

mod harness;

use harness::{Command, Event, FetchFailure, NodeConfig, TestNode, scenario, test_bytes};
use keystone_core::content::{ChunkState, ContentStore, calc_chunk_size};
use libp2p::{Multiaddr, multiaddr::Protocol};

const KIB: usize = 1024;

/// A file of `chunks` chunks, the last one short.
fn file_of_chunks(chunks: usize, seed: u8) -> Vec<u8> {
    let chunk = calc_chunk_size(1) as usize;
    test_bytes((chunks - 1) * chunk + 1234, seed)
}

fn tcp_port(addr: &Multiaddr) -> Option<u16> {
    addr.iter().find_map(|part| match part {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    })
}

/// A relay, and two nodes connected to it and not to each other. `b` holds a reservation,
/// so `relay.circuit_to(b.peer_id)` reaches it. `listen` gives `a` and `b` listeners of
/// their own: without one, a node can be reached through the relay only.
async fn relay_and_two_nodes(listen: bool) -> (TestNode, TestNode, TestNode) {
    let mut relay = TestNode::start().await;
    // A relay hands its own address out with each reservation, and refuses when it has none.
    relay.send(Command::ExternalAddress(relay.listen_addr()));

    let node = || {
        TestNode::start_with(NodeConfig {
            listen,
            ..NodeConfig::default()
        })
    };
    let mut a = node().await;
    let mut b = node().await;

    b.send(Command::Dial(relay.addr()));
    b.expect_identified(relay.peer_id).await;
    relay.expect_identified(b.peer_id).await;
    b.send(Command::Listen(relay.circuit()));
    b.expect_event(Event::ReservationAccepted {
        relay: relay.peer_id,
    })
    .await;

    a.send(Command::Dial(relay.addr()));
    a.expect_identified(relay.peer_id).await;
    relay.expect_identified(a.peer_id).await;

    (relay, a, b)
}

/// A node that crashed after `kept` chunks of a `chunks`-chunk fetch from `publisher`.
/// Returns the hash, the bytes, and the dead node's key and files.
async fn crash_mid_fetch(
    publisher: &mut TestNode,
    chunks: usize,
    kept: usize,
) -> (String, Vec<u8>, harness::Remains) {
    let bytes = file_of_chunks(chunks, 3);
    let mut fetcher = TestNode::start_with(NodeConfig {
        crash_after_chunks: Some(kept),
        ..NodeConfig::default()
    })
    .await;
    fetcher.connect(publisher).await;
    let hash = publisher.publish(&bytes).await;

    fetcher.send(Command::Fetch {
        hash: hash.clone(),
        from: publisher.peer_id,
    });
    fetcher.expect_event(Event::Crashed).await;
    let fetcher_id = fetcher.peer_id;
    let remains = fetcher.kill().await;

    // Once the publisher has seen the connection drop, nothing more from the dead node can
    // reach it, so what it serves from here on is for whoever comes next.
    publisher
        .expect_event(Event::Disconnected {
            peer: fetcher_id,
            relayed: false,
        })
        .await;
    publisher.drain();
    (hash, bytes, remains)
}

// Scenario 1. mDNS is multicast on the local network: this needs a network interface other
// than loopback, with multicast allowed between sockets on the same machine.
//
// mDNS reports a peer at the address of the interface the announcement arrived on, with the
// port the peer listens on. These nodes listen on loopback only, so that address is not one
// the harness may dial, and nothing would answer there. The test stops at discovery.
#[tokio::test]
async fn mdns_discovers_a_peer_on_the_same_machine() {
    scenario(async {
        let mut a = TestNode::start().await;
        let mut b = TestNode::start().await;

        let (a_addr, b_addr) = (a.addr(), b.addr());
        for (node, other) in [(&mut a, &b_addr), (&mut b, &a_addr)] {
            let wanted = other.iter().last();
            let found = node
                .expect("to discover the other node over mDNS", |e| match e {
                    Event::MdnsDiscovered { addr, .. } if addr.iter().last() == wanted => {
                        Some(addr.clone())
                    }
                    _ => None,
                })
                .await;
            assert_eq!(tcp_port(&found), tcp_port(other), "the port it listens on");
        }
    })
    .await;
}

// Scenario 2.
#[tokio::test]
async fn publish_then_look_up_and_fetch() {
    scenario(async {
        let mut publisher = TestNode::start().await;
        let mut fetcher = TestNode::start().await;
        fetcher.connect(&mut publisher).await;

        let bytes = test_bytes(200 * KIB, 1);
        let hash = publisher.publish(&bytes).await;
        assert_eq!(hash, hex::encode(blake3::hash(&bytes).as_bytes()));

        assert_eq!(fetcher.lookup(&hash).await, Some(publisher.peer_id));
        assert_eq!(fetcher.fetch(&hash, publisher.peer_id).await, Ok(()));

        let store = fetcher.store();
        assert_eq!(store.get(&hash), Some(bytes));
        assert!(store.load_meta(&hash).is_none(), "no resume state is left");
    })
    .await;
}

// Scenario 2, the one-message protocol kept for small files.
#[tokio::test]
async fn fetch_a_small_file_in_one_message() {
    scenario(async {
        let mut publisher = TestNode::start().await;
        let mut fetcher = TestNode::start().await;
        fetcher.connect(&mut publisher).await;

        let bytes = test_bytes(64 * KIB, 2);
        let hash = publisher.publish(&bytes).await;
        assert_eq!(fetcher.fetch_whole(&hash, publisher.peer_id).await, Ok(()));
        assert_eq!(fetcher.store().get(&hash), Some(bytes));
    })
    .await;
}

// Scenario 2, the other way: nothing was published.
#[tokio::test]
async fn a_file_nobody_published_is_not_found() {
    scenario(async {
        let mut a = TestNode::start().await;
        let mut b = TestNode::start().await;
        a.connect(&mut b).await;

        let hash = hex::encode(blake3::hash(b"never published").as_bytes());
        assert_eq!(a.lookup(&hash).await, None);
        assert_eq!(a.fetch(&hash, b.peer_id).await, Err(FetchFailure::NotFound));
        assert_eq!(
            a.fetch_whole(&hash, b.peer_id).await,
            Err(FetchFailure::NotFound)
        );
        assert!(!a.store().has(&hash));
    })
    .await;
}

// Scenario 3.
#[tokio::test]
async fn a_killed_fetch_resumes_with_only_the_missing_chunks() {
    scenario(async {
        const CHUNKS: usize = 11;
        const KEPT: usize = 4;
        let mut publisher = TestNode::start().await;
        let (hash, bytes, remains) = crash_mid_fetch(&mut publisher, CHUNKS, KEPT).await;

        // On disk: the chunks that arrived are marked, the rest are still wanted.
        let record = ContentStore::new(remains.dir.path())
            .unwrap()
            .load_meta(&hash)
            .expect("the resume state survives the crash");
        assert_eq!(record.chunks.len(), CHUNKS);
        let missing = record.pending_chunks();
        assert_eq!(missing.len(), CHUNKS - KEPT);
        assert_eq!(
            record
                .chunks
                .iter()
                .filter(|c| matches!(c, ChunkState::Complete))
                .count(),
            KEPT
        );

        // The same node comes back: same key, same files.
        let mut fetcher = TestNode::start_with(NodeConfig {
            identity: Some(remains.identity),
            dir: Some(remains.dir),
            ..NodeConfig::default()
        })
        .await;
        fetcher.connect(&mut publisher).await;
        assert_eq!(fetcher.fetch(&hash, publisher.peer_id).await, Ok(()));

        let store = fetcher.store();
        assert_eq!(store.get(&hash), Some(bytes));
        assert!(store.load_meta(&hash).is_none(), "no resume state is left");

        // The publisher was asked for the missing chunks and no others.
        let mut asked: Vec<u64> = publisher
            .drain()
            .into_iter()
            .filter_map(|e| match e {
                Event::ChunkServed { index, .. } => Some(index),
                _ => None,
            })
            .collect();
        asked.sort_unstable();
        assert_eq!(asked, missing);
    })
    .await;
}

// Scenario 3, what the half-finished file looks like to everyone else in the meantime.
#[tokio::test]
#[ignore = "bug: begin_fetch writes a download at the path of a finished file, so ContentStore::has, get and serve_chunk hand out an unfinished, unchecked file"]
async fn a_half_fetched_file_is_not_served_to_other_peers() {
    scenario(async {
        let mut publisher = TestNode::start().await;
        let (hash, _bytes, remains) = crash_mid_fetch(&mut publisher, 4, 2).await;

        let mut half = TestNode::start_with(NodeConfig {
            identity: Some(remains.identity),
            dir: Some(remains.dir),
            ..NodeConfig::default()
        })
        .await;
        assert!(half.store().load_meta(&hash).is_some(), "still unfinished");

        let mut other = TestNode::start().await;
        other.connect(&mut half).await;
        // Chunk 3 never arrived; chunk 0 may have, but nothing checked it against the hash.
        assert_eq!(
            other.fetch_whole(&hash, half.peer_id).await,
            Err(FetchFailure::NotFound)
        );
        assert_eq!(
            other.fetch(&hash, half.peer_id).await,
            Err(FetchFailure::NotFound)
        );
        assert!(!half.store().has(&hash), "an unfinished file is not held");
    })
    .await;
}

// Scenario 4. Chunks carry no hash of their own, so the bad one is caught when the whole
// file is checked: the fetch fails and nothing of the file is kept.
#[tokio::test]
async fn a_corrupted_chunk_fails_the_fetch_and_nothing_is_kept() {
    scenario(async {
        let bytes = file_of_chunks(4, 4);
        let mut liar = TestNode::start_with(NodeConfig {
            corrupt_chunk: Some(2),
            ..NodeConfig::default()
        })
        .await;
        let mut honest = TestNode::start().await;
        let mut fetcher = TestNode::start().await;
        fetcher.connect(&mut liar).await;
        fetcher.connect(&mut honest).await;

        let hash = liar.publish(&bytes).await;
        assert_eq!(
            fetcher.fetch(&hash, liar.peer_id).await,
            Err(FetchFailure::HashMismatch)
        );
        let store = fetcher.store();
        assert!(!store.has(&hash), "the bad file is gone");
        assert!(store.get(&hash).is_none());
        assert!(
            store.load_meta(&hash).is_none(),
            "and so is its resume state"
        );

        // The same file from a peer that sends it intact still gets through.
        assert_eq!(honest.publish(&bytes).await, hash);
        assert_eq!(fetcher.fetch(&hash, honest.peer_id).await, Ok(()));
        assert_eq!(fetcher.store().get(&hash), Some(bytes));
    })
    .await;
}

// Scenario 5. Neither end has a listener, so the relay is the only way between them and the
// attempt to go direct cannot succeed.
#[tokio::test]
async fn fetch_through_a_relay() {
    scenario(async {
        let (mut relay, mut a, mut b) = relay_and_two_nodes(false).await;

        let bytes = test_bytes(32 * KIB, 5);
        let hash = b.publish(&bytes).await;
        assert_eq!(a.lookup(&hash).await, Some(b.peer_id));

        a.send(Command::Dial(relay.circuit_to(b.peer_id)));
        a.expect_connected(b.peer_id, true).await;
        b.expect_connected(a.peer_id, true).await;
        relay
            .expect_event(Event::CircuitOpened {
                src: a.peer_id,
                dst: b.peer_id,
            })
            .await;

        assert_eq!(a.fetch(&hash, b.peer_id).await, Ok(()));
        assert_eq!(a.store().get(&hash), Some(bytes));

        let (a_id, b_id) = (a.peer_id, b.peer_id);
        for (node, peer) in [(&mut a, b_id), (&mut b, a_id)] {
            let direct = Event::Connected {
                peer,
                relayed: false,
            };
            assert!(
                !node.drain().contains(&direct),
                "the two never met directly"
            );
        }
    })
    .await;
}

// Scenario 5, with a file of ordinary size.
#[tokio::test]
#[ignore = "bug: the relay server runs with relay::Config::default(), which closes a circuit after 128 KiB, less than one 512 KiB chunk"]
async fn fetch_a_whole_chunk_through_a_relay() {
    scenario(async {
        let (relay, mut a, mut b) = relay_and_two_nodes(false).await;

        let bytes = test_bytes(300 * KIB, 6);
        let hash = b.publish(&bytes).await;
        a.send(Command::Dial(relay.circuit_to(b.peer_id)));
        a.expect_connected(b.peer_id, true).await;

        assert_eq!(a.fetch(&hash, b.peer_id).await, Ok(()));
        assert_eq!(a.store().get(&hash), Some(bytes));
    })
    .await;
}

// Scenario 6. Both ends listen on loopback, but `a` only knows the way through the relay.
#[tokio::test]
async fn a_relayed_connection_upgrades_to_a_direct_one() {
    scenario(async {
        let (relay, mut a, mut b) = relay_and_two_nodes(true).await;

        a.send(Command::Dial(relay.circuit_to(b.peer_id)));
        a.expect_connected(b.peer_id, true).await;
        b.expect_connected(a.peer_id, true).await;

        // `a` opened the relayed connection, so it is `a` that dials out and reports the
        // upgrade. `b` sees the new connection arrive.
        a.expect_event(Event::DirectUpgrade {
            peer: b.peer_id,
            error: None,
        })
        .await;
        a.expect_connected(b.peer_id, false).await;
        b.expect_connected(a.peer_id, false).await;
    })
    .await;
}

// Scenario 6, and what the direct connection is for: a file too big for the relay.
#[tokio::test]
#[ignore = "bug: nothing prefers the direct connection; requests are spread over every connection to a peer, so after a DCUtR upgrade chunks still cross the relay and hit its 128 KiB limit"]
async fn after_the_upgrade_a_fetch_no_longer_crosses_the_relay() {
    scenario(async {
        let (relay, mut a, mut b) = relay_and_two_nodes(true).await;
        // Enough chunk requests that every connection between the two carries at least one.
        let bytes = file_of_chunks(8, 7);
        let hash = b.publish(&bytes).await;

        a.send(Command::Dial(relay.circuit_to(b.peer_id)));
        a.expect_event(Event::DirectUpgrade {
            peer: b.peer_id,
            error: None,
        })
        .await;

        assert_eq!(a.fetch(&hash, b.peer_id).await, Ok(()));
        assert_eq!(a.store().get(&hash), Some(bytes));
    })
    .await;
}
