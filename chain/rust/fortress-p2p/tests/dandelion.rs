//! Integration tests for Dandelion++ stem/fluff relaying (loopback).
//!
//! Harness mirrors `tests/overlay.rs`: real libp2p swarms in-process,
//! Kademlia discovery via a single bootnode, event inboxes per node.

use fortress_p2p::{spawn, Config, DandelionParams, Mode, NodeEvent, NodeHandle};
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

const GENESIS: [u8; 32] = [7u8; 32];
const LONG: Duration = Duration::from_secs(120);

struct TestNode {
    handle: NodeHandle,
    events: UnboundedReceiver<NodeEvent>,
    join: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    keypair: Keypair,
    addrs: Vec<Multiaddr>,
    inbox: Vec<NodeEvent>,
}

fn base_config(keypair: &Keypair) -> Config {
    let mut cfg = Config::default();
    cfg.genesis_hash = GENESIS;
    cfg.keypair = Some(keypair.clone());
    cfg.listen = vec![
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap(),
    ];
    cfg.heartbeat_ms = 500;
    cfg.reconnect_base_secs = 1;
    cfg
}

fn dandelion_config(keypair: &Keypair, params: DandelionParams) -> Config {
    let mut cfg = base_config(keypair);
    cfg.dandelion = Some(true);
    cfg.dandelion_params = params;
    cfg
}

fn params(q: f64, epoch_secs: u64, embargo_min_ms: u64, embargo_max_ms: u64) -> DandelionParams {
    DandelionParams {
        q,
        epoch_secs,
        embargo_min_ms,
        embargo_max_ms,
    }
}

async fn start(cfg: Config, keypair: Keypair) -> TestNode {
    let (handle, mut events, join) = spawn(cfg).expect("spawn node");
    let mut addrs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while addrs.len() < 2 && Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(3), events.recv()).await {
            Ok(Some(NodeEvent::Listening(a))) => addrs.push(a),
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    assert_eq!(addrs.len(), 2, "node should listen on tcp + quic");
    TestNode {
        handle,
        events,
        join: Some(join),
        keypair,
        addrs,
        inbox: Vec::new(),
    }
}

impl TestNode {
    fn peer_id(&self) -> PeerId {
        self.handle.peer_id()
    }

    fn bootnode_addrs(&self) -> Vec<Multiaddr> {
        self.addrs
            .iter()
            .map(|a| format!("{a}/p2p/{}", self.peer_id()).parse().unwrap())
            .collect()
    }

    fn drain(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            self.inbox.push(ev);
        }
    }

    async fn wait_peers(&mut self, n: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            self.drain();
            if let Ok(peers) = self.handle.peers().await {
                if peers.len() >= n {
                    return true;
                }
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// True when this node knows `payload` via either plane event
    /// (stem receipt or fluff delivery).
    fn knows(&mut self, payload: &[u8]) -> bool {
        self.drain();
        self.inbox.iter().any(|ev| match ev {
            NodeEvent::Announcement { payload: p, .. } => p == payload,
            NodeEvent::StemReceived { payload: p, .. } => p == payload,
            _ => false,
        })
    }

    async fn wait_knows(&mut self, payload: &[u8], timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.knows(payload) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn stem_receipts(&mut self, payload: &[u8]) -> Vec<PeerId> {
        self.drain();
        self.inbox
            .iter()
            .filter_map(|ev| match ev {
                NodeEvent::StemReceived { from, payload: p } if p == payload => Some(*from),
                _ => None,
            })
            .collect()
    }

    async fn wait_stem_from(
        &mut self,
        payload: &[u8],
        from: PeerId,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.stem_receipts(payload).contains(&from) {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn announcements_from(&mut self, payload: &[u8], author: PeerId) -> usize {
        self.drain();
        self.inbox
            .iter()
            .filter(|ev| matches!(ev, NodeEvent::Announcement { peer, payload: p, .. } if *peer == author && p == payload))
            .count()
    }

    async fn wait_announcement_from(
        &mut self,
        payload: &[u8],
        author: PeerId,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.announcements_from(payload, author) >= 1 {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn publish_until_ok(&mut self, payload: &[u8], timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.handle.publish_tx(payload.to_vec()).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if Instant::now() > deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            }
        }
    }

    async fn stop(mut self) {
        let _ = self.handle.shutdown().await;
        if let Some(join) = self.join.take() {
            let _ = tokio::time::timeout(Duration::from_secs(10), join).await;
        }
    }

    /// Abrupt kill: abort the driver task without a graceful shutdown
    /// (simulates a crashed / partitioned node).
    async fn kill(mut self) {
        if let Some(join) = self.join.take() {
            join.abort();
            let _ = tokio::time::timeout(Duration::from_secs(5), join).await;
        }
    }
}

/// Start `n` nodes; node 0 is the only bootnode. `make` builds each
/// node's config from its index, keypair, and (for i > 0) node 0's
/// bootnode addresses.
async fn start_network_f<F>(n: usize, make: F) -> Vec<TestNode>
where
    F: Fn(usize, &Keypair, Option<Vec<Multiaddr>>) -> Config,
{
    let boot_kp = Keypair::generate_ed25519();
    let boot = start(make(0, &boot_kp, None), boot_kp).await;
    let boot_addrs = boot.bootnode_addrs();
    let mut nodes = vec![boot];
    for i in 1..n {
        let kp = Keypair::generate_ed25519();
        let cfg = make(i, &kp, Some(boot_addrs.clone()));
        nodes.push(start(cfg, kp).await);
    }
    for node in nodes.iter_mut() {
        assert!(
            node.wait_peers(n - 1, LONG).await,
            "node {} should discover {} peers via bootnode",
            node.peer_id(),
            n - 1
        );
    }
    nodes
}

async fn start_network_dandelion(n: usize, p: DandelionParams) -> Vec<TestNode> {
    start_network_f(n, |_, kp, boot| {
        let mut cfg = dandelion_config(kp, p);
        if let Some(b) = boot {
            cfg.bootnodes = b;
        }
        cfg
    })
    .await
}

/// (a) Stem path taken: with q = 0 and a very long embargo, an
/// originated tx travels stem hops and never appears as gossip —
/// least of all authored by the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stem_path_before_gossip() {
    let p = params(0.0, 600, 300_000, 300_000);
    let mut nodes = start_network_dandelion(5, p).await;
    let origin_idx = 4;
    let origin = nodes[origin_idx].peer_id();

    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for i in 0..6u8 {
        let payload = format!("stem-path-{i}").into_bytes();
        nodes[origin_idx]
            .handle
            .publish_tx(payload.clone())
            .await
            .expect("originate via stem");
        payloads.push(payload);
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    // Let the stems run their course.
    tokio::time::sleep(Duration::from_secs(5)).await;

    // The origin never published anything via gossip.
    let stats = nodes[origin_idx].handle.stats().await.unwrap();
    assert_eq!(
        stats.published, 0,
        "origin must not gossip while dandelion stemming works"
    );
    assert_eq!(stats.stem_sent, 6, "origin stemmed every tx");

    let mut total_hops = 0usize;
    let mut max_hops = 0usize;
    for payload in &payloads {
        // No node saw a gossip announcement authored by the origin.
        for node in nodes.iter_mut() {
            assert_eq!(
                node.announcements_from(payload, origin),
                0,
                "origin-authored gossip copy must not exist for {payload:?}"
            );
        }
        // Count stem hops across the network (each StemReceived is one
        // hop landing).
        let mut hops = 0usize;
        for node in nodes.iter_mut() {
            node.drain();
            hops += node
                .inbox
                .iter()
                .filter(|ev| matches!(ev, NodeEvent::StemReceived { payload: pl, .. } if pl == payload))
                .count();
        }
        assert!(hops >= 1, "payload {payload:?} should traverse >= 1 stem hop");
        total_hops += hops;
        max_hops = max_hops.max(hops);
    }
    assert!(
        max_hops >= 2,
        "at least one tx should traverse >= 2 stem hops (total hops {total_hops})"
    );
    for node in nodes {
        node.stop().await;
    }
}

/// (b) Fluff eventually delivers to all peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fluff_delivers_to_all() {
    let p = params(0.25, 600, 2_000, 4_000);
    let mut nodes = start_network_dandelion(5, p).await;
    let payload = b"fluff-for-everyone".to_vec();
    nodes[0]
        .publish_until_ok(&payload, LONG)
        .await
        .expect("originate");
    for (i, node) in nodes.iter_mut().enumerate().skip(1) {
        assert!(
            node.wait_knows(&payload, Duration::from_secs(60)).await,
            "node {i} should learn the tx via stem or fluff"
        );
    }
    // Fluff really happened: at least two nodes got a public
    // (Announcement) delivery, not just stem relays.
    let mut announcements = 0usize;
    for node in nodes.iter_mut().skip(1) {
        node.drain();
        announcements += node
            .inbox
            .iter()
            .filter(|ev| matches!(ev, NodeEvent::Announcement { payload: pl, .. } if *pl == payload))
            .count();
    }
    assert!(
        announcements >= 2,
        "fluff phase should publicly deliver to multiple nodes, got {announcements}"
    );
    for node in nodes {
        node.stop().await;
    }
}

/// (c, deterministic) Embargo recovery: the origin's chosen stem peer
/// has Dandelion++ disabled and refuses stem traffic. The stem cannot
/// proceed; the origin's embargo must fire and fluff the origin's own
/// envelope, delivering the tx to everyone including the refuser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embargo_recovers_refused_stem() {
    let p = params(0.15, 1, 1_500, 2_500);
    // node 0: origin (dandelion on). node 1: refuser (dandelion off).
    // nodes 2,3: dandelion on.
    let mut nodes = start_network_f(4, |i, kp, boot| {
        let mut cfg = if i == 1 {
            base_config(kp)
        } else {
            dandelion_config(kp, p)
        };
        if let Some(b) = boot {
            cfg.bootnodes = b;
        }
        cfg
    })
    .await;
    let origin = nodes[0].peer_id();
    let refuser = nodes[1].peer_id();

    // Warm the gossip mesh with a throwaway stemmed tx.
    nodes[0]
        .publish_until_ok(b"warmup-embargo", LONG)
        .await
        .expect("warmup originate");
    for node in nodes.iter_mut().skip(1) {
        let _ = node.wait_knows(b"warmup-embargo", Duration::from_secs(60)).await;
    }

    // Up to 3 attempts (an epoch boundary between the stem_peer poll
    // and the publish could reroute one attempt to a live peer).
    let mut done = false;
    for attempt in 0..3u8 {
        // Wait for an epoch in which the origin's stem peer is the
        // refuser.
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut chosen = false;
        while Instant::now() < deadline {
            match nodes[0].handle.stem_peer().await {
                Ok(Some(sp)) if sp == refuser => {
                    chosen = true;
                    break;
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(chosen, "origin should eventually select the refuser as stem peer");
        let payload = format!("embargo-refused-{attempt}").into_bytes();
        nodes[0]
            .handle
            .publish_tx(payload.clone())
            .await
            .expect("originate to refuser");
        // The embargo (<= 2.5 s) must fire and the origin's own fluff
        // must reach everyone, including the refuser, authored by the
        // origin.
        let mut all = true;
        for node in nodes.iter_mut().skip(1) {
            if !node
                .wait_announcement_from(&payload, origin, Duration::from_secs(30))
                .await
            {
                all = false;
            }
        }
        let stats = nodes[0].handle.stats().await.unwrap();
        if all && stats.embargo_fluffed >= 1 {
            done = true;
            break;
        }
    }
    assert!(done, "embargo must recover a refused stem and deliver to all");
    for node in nodes {
        node.stop().await;
    }
}

/// (c, kill variant) The origin's stem peer is killed after being
/// chosen. The tx must still reach every surviving node — via stem
/// fail-over selection or via the origin's embargo fluff. When the
/// stem provably went to the killed peer, the embargo must be the
/// mechanism that recovered it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stem_peer_killed_delivery() {
    let p = params(0.15, 600, 1_500, 3_000);
    let mut nodes = start_network_dandelion(5, p).await;
    let origin_idx = 4;
    let origin = nodes[origin_idx].peer_id();

    // Probe: learn the origin's current stem peer from the stem event.
    nodes[origin_idx]
        .publish_until_ok(b"probe-kill", LONG)
        .await
        .expect("probe originate");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stem_peer_idx: Option<usize> = None;
    while Instant::now() < deadline && stem_peer_idx.is_none() {
        for (i, node) in nodes.iter_mut().enumerate() {
            if i != origin_idx && !node.stem_receipts(b"probe-kill").is_empty() {
                if node.stem_receipts(b"probe-kill").contains(&origin) {
                    stem_peer_idx = Some(i);
                    break;
                }
            }
        }
        if stem_peer_idx.is_none() {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    let victim_idx = stem_peer_idx.expect("probe should reveal the stem peer");
    let victim = nodes[victim_idx].peer_id();

    // Kill the stem peer, then originate immediately.
    let killed = nodes.remove(victim_idx);
    killed.kill().await;
    let payload = b"after-kill".to_vec();
    // Origin index shifts if the victim was before it.
    let origin_idx = nodes.iter().position(|n| n.peer_id() == origin).unwrap();
    nodes[origin_idx]
        .handle
        .publish_tx(payload.clone())
        .await
        .expect("originate after kill");

    // Every surviving node learns the tx.
    for (i, node) in nodes.iter_mut().enumerate() {
        if i == origin_idx {
            continue;
        }
        assert!(
            node.wait_knows(&payload, Duration::from_secs(90)).await,
            "surviving node {i} should learn the tx despite the killed stem peer"
        );
    }
    // If the origin's stem for this tx went to the killed peer, the
    // embargo is the only possible recovery: it must have fired.
    nodes[origin_idx].drain();
    let stemmed_to_victim = nodes[origin_idx].inbox.iter().any(|ev| {
        matches!(ev, NodeEvent::StemForwarded { from: None, to, payload: pl }
            if *to == victim && *pl == payload)
    });
    if stemmed_to_victim {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut fired = false;
        while Instant::now() < deadline {
            let stats = nodes[origin_idx].handle.stats().await.unwrap();
            if stats.embargo_fluffed >= 1 {
                fired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(fired, "embargo must fire when the stem peer dies mid-stem");
    }
    for node in nodes {
        node.stop().await;
    }
}

/// (e) Stem-peer rotation across epochs: two txs originated in
/// different epochs use different first hops (with >= 3 candidates).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stem_peer_rotates_across_epochs() {
    let p = params(0.15, 1, 5_000, 8_000);
    let mut nodes = start_network_dandelion(5, p).await;
    let origin_idx = 0;
    let origin = nodes[origin_idx].peer_id();

    // Phase 1: the selection itself rotates across epochs.
    let mut seen: HashSet<PeerId> = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline && seen.len() < 2 {
        if let Ok(Some(sp)) = nodes[origin_idx].handle.stem_peer().await {
            seen.insert(sp);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        seen.len() >= 2,
        "stem peer selection should rotate across epochs, saw {seen:?}"
    );

    // Phase 2: originate in two epochs with different selections and
    // confirm the observed first hops match the selections.
    let mut first_hops: HashSet<PeerId> = HashSet::new();
    let mut counter = 0u8;
    let deadline = Instant::now() + Duration::from_secs(240);
    while Instant::now() < deadline && first_hops.len() < 2 {
        let current = nodes[origin_idx].handle.stem_peer().await.ok().flatten();
        let Some(target) = current else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if first_hops.contains(&target) {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        counter += 1;
        let payload = format!("rotate-{counter}").into_bytes();
        nodes[origin_idx]
            .handle
            .publish_tx(payload.clone())
            .await
            .expect("originate for rotation check");
        // Find the target node's index and wait for its stem receipt.
        if let Some(tidx) = nodes.iter().position(|n| n.peer_id() == target) {
            if nodes[tidx]
                .wait_stem_from(&payload, origin, Duration::from_secs(15))
                .await
            {
                first_hops.insert(target);
            }
        }
    }
    assert!(
        first_hops.len() >= 2,
        "two epochs should yield two different first hops, got {first_hops:?}"
    );
    for node in nodes {
        node.stop().await;
    }
}

/// (f) Observer first-seen fractions: a passive observer node that is
/// connected to everyone records, per originated tx, which peer it
/// first saw the tx from. With direct gossip that is (by construction
/// of the envelope author) the origin ~always; with Dandelion++ it
/// should be the origin in only a minority of cases. This is a harness
/// measurement, not an anonymity proof — see the design doc.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observer_first_seen_fractions() {
    const M: u8 = 16;

    // ---- Phase OFF: direct gossip.
    let off_fraction = {
        let mut nodes = start_network_f(6, |_, kp, boot| {
            let mut cfg = base_config(kp);
            cfg.mode = Mode::HighSpeed;
            if let Some(b) = boot {
                cfg.bootnodes = b;
            }
            cfg
        })
        .await;
        let origin = nodes[1].peer_id();
        // Warm the mesh.
        nodes[1]
            .publish_until_ok(b"obs-warmup-off", LONG)
            .await
            .expect("warmup");
        let _ = nodes[5].wait_knows(b"obs-warmup-off", LONG).await;
        let mut payloads = Vec::new();
        for i in 0..M {
            let payload = format!("obs-off-{i}").into_bytes();
            nodes[1]
                .handle
                .publish_tx(payload.clone())
                .await
                .expect("originate off");
            payloads.push(payload);
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let first_seen = collect_first_seen(&mut nodes[5], &payloads, LONG).await;
        let hits = first_seen.values().filter(|src| **src == origin).count();
        for node in nodes {
            node.stop().await;
        }
        hits as f64 / M as f64
    };

    // ---- Phase ON: Dandelion++.
    let on_fraction = {
        let p = params(0.2, 2, 2_000, 5_000);
        let mut nodes = start_network_dandelion(6, p).await;
        let origin = nodes[1].peer_id();
        nodes[1]
            .publish_until_ok(b"obs-warmup-on", LONG)
            .await
            .expect("warmup");
        for node in nodes.iter_mut().skip(1) {
            let _ = node.wait_knows(b"obs-warmup-on", Duration::from_secs(60)).await;
        }
        let mut payloads = Vec::new();
        for i in 0..M {
            let payload = format!("obs-on-{i}").into_bytes();
            nodes[1]
                .handle
                .publish_tx(payload.clone())
                .await
                .expect("originate on");
            payloads.push(payload);
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        let first_seen = collect_first_seen(&mut nodes[5], &payloads, LONG).await;
        let hits = first_seen.values().filter(|src| **src == origin).count();
        for node in nodes {
            node.stop().await;
        }
        hits as f64 / M as f64
    };

    println!(
        "observer first-seen-is-origin fraction: direct gossip = {off_fraction:.3}, \
         dandelion = {on_fraction:.3} (n = {M} each)"
    );
    assert!(
        off_fraction >= 0.99,
        "direct gossip: the origin should be the first-seen source ~always, got {off_fraction}"
    );
    assert!(
        on_fraction <= 0.5,
        "dandelion: the origin should be the first-seen source in a minority of cases, got {on_fraction}"
    );
    assert!(on_fraction < off_fraction);
}

/// Drain `observer`'s inbox until every payload in `payloads` has a
/// recorded first-seen source (stem sender for stem copies, envelope
/// author for gossip copies), in arrival order.
async fn collect_first_seen(
    observer: &mut TestNode,
    payloads: &[Vec<u8>],
    timeout: Duration,
) -> HashMap<Vec<u8>, PeerId> {
    let mut first: HashMap<Vec<u8>, PeerId> = HashMap::new();
    let wanted: HashSet<Vec<u8>> = payloads.iter().cloned().collect();
    let deadline = Instant::now() + timeout;
    while first.len() < payloads.len() && Instant::now() < deadline {
        observer.drain();
        for ev in &observer.inbox {
            match ev {
                NodeEvent::StemReceived { from, payload }
                    if wanted.contains(payload) && !first.contains_key(payload) =>
                {
                    first.insert(payload.clone(), *from);
                }
                NodeEvent::Announcement { peer, payload, .. }
                    if wanted.contains(payload) && !first.contains_key(payload) =>
                {
                    first.insert(payload.clone(), *peer);
                }
                _ => {}
            }
        }
        if first.len() < payloads.len() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    assert_eq!(
        first.len(),
        payloads.len(),
        "observer should eventually see every originated tx"
    );
    first
}
