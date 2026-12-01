//! Integration tests for the public-plane overlay (loopback only).
//!
//! These tests run real libp2p swarms in-process: Kademlia discovery via a
//! single bootnode (no manual full mesh), GossipSub announcement
//! propagation, restart/reconnect, and the negative paths of the envelope
//! gate (replay, bad signature, wrong genesis, consensus topics, oversize,
//! flooding).

use fortress_p2p::envelope::{topic_name, Envelope, TopicKind, MAX_PAYLOAD};
use fortress_p2p::{spawn, Config, Mode, NodeEvent, NodeHandle};
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

const GENESIS: [u8; 32] = [7u8; 32];
const LONG: Duration = Duration::from_secs(120);

struct TestNode {
    handle: NodeHandle,
    events: UnboundedReceiver<NodeEvent>,
    join: Option<JoinHandle<()>>,
    keypair: Keypair,
    addrs: Vec<Multiaddr>,
    inbox: Vec<NodeEvent>,
}

fn test_config(keypair: &Keypair) -> Config {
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

    /// Wait for an announcement matching `pred`; consumes it from the inbox.
    async fn wait_announcement<F: Fn(&[u8], TopicKind, PeerId) -> bool>(
        &mut self,
        timeout: Duration,
        pred: F,
    ) -> Option<(TopicKind, u64, u64, Vec<u8>)> {
        let deadline = Instant::now() + timeout;
        loop {
            self.drain();
            let pos = self.inbox.iter().position(|ev| match ev {
                NodeEvent::Announcement {
                    peer,
                    topic,
                    payload,
                    ..
                } => pred(payload, *topic, *peer),
                _ => false,
            });
            if let Some(pos) = pos {
                if let NodeEvent::Announcement {
                    topic,
                    height,
                    seq,
                    payload,
                    ..
                } = self.inbox.remove(pos)
                {
                    return Some((topic, height, seq, payload));
                }
            }
            if Instant::now() > deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    fn count_announcements(&mut self, payload: &[u8]) -> usize {
        self.drain();
        self.inbox
            .iter()
            .filter(|ev| matches!(ev, NodeEvent::Announcement { payload: p, .. } if p == payload))
            .count()
    }

    async fn publish_until_ok(
        &mut self,
        kind: TopicKind,
        height: u64,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            let res = match kind {
                TopicKind::Tx => self.handle.publish_tx(payload.to_vec()).await,
                TopicKind::Block => self.handle.publish_block(height, payload.to_vec()).await,
            };
            match res {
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
}

/// Start `n` nodes where node 0 is the only bootnode; every other node is
/// configured with node 0's addresses only. Full connectivity must emerge
/// from Kademlia discovery, not from manual dialling.
async fn start_network(n: usize) -> Vec<TestNode> {
    let boot_kp = Keypair::generate_ed25519();
    let boot = start(test_config(&boot_kp), boot_kp).await;
    let boot_addrs = boot.bootnode_addrs();
    let mut nodes = vec![boot];
    for _ in 1..n {
        let kp = Keypair::generate_ed25519();
        let mut cfg = test_config(&kp);
        cfg.bootnodes = boot_addrs.clone();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_and_propagation() {
    let mut nodes = start_network(5).await;
    // tx announcement from node 4 reaches everyone else.
    nodes[4]
        .publish_until_ok(TopicKind::Tx, 0, b"hello-fortyx", LONG)
        .await
        .expect("publish tx");
    let from = nodes[4].peer_id();
    for node in nodes.iter_mut().take(4) {
        let got = node
            .wait_announcement(LONG, |p, t, src| {
                p == b"hello-fortyx" && t == TopicKind::Tx && src == from
            })
            .await;
        assert!(got.is_some(), "node {} missed tx announcement", node.peer_id());
    }
    // block announcement from node 1 reaches everyone else.
    nodes[1]
        .publish_until_ok(TopicKind::Block, 100, b"block-100", LONG)
        .await
        .expect("publish block");
    let from = nodes[1].peer_id();
    for (i, node) in nodes.iter_mut().enumerate() {
        if i == 1 {
            continue;
        }
        let got = node
            .wait_announcement(LONG, |p, t, src| {
                p == b"block-100" && t == TopicKind::Block && src == from
            })
            .await;
        assert!(
            got.is_some(),
            "node {} missed block announcement",
            node.peer_id()
        );
        assert_eq!(got.unwrap().1, 100, "block height must propagate");
    }
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_rediscovers_and_receives() {
    let mut nodes = start_network(3).await;
    let boot_addrs = nodes[0].bootnode_addrs();
    // Kill node 2 and restart it with the same identity.
    let victim = nodes.remove(2);
    let kp = victim.keypair.clone();
    victim.stop().await;
    // Give the network a moment to notice the disconnect.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut cfg = test_config(&kp);
    cfg.bootnodes = boot_addrs;
    let mut restarted = start(cfg, kp).await;
    assert!(
        restarted.wait_peers(2, LONG).await,
        "restarted node should rediscover peers"
    );
    // A fresh announcement from node 1 reaches the restarted node.
    nodes[1]
        .publish_until_ok(TopicKind::Tx, 0, b"after-restart", LONG)
        .await
        .expect("publish after restart");
    let got = restarted
        .wait_announcement(LONG, |p, _, _| p == b"after-restart")
        .await;
    assert!(got.is_some(), "restarted node missed announcement");
    restarted.stop().await;
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn negative_paths_and_ban() {
    let mut nodes = start_network(4).await;
    // roles: 0 boot, 1 victim, 2 attacker, 3 honest
    let tx_topic = topic_name(&GENESIS, TopicKind::Tx);
    let attacker_kp = nodes[2].keypair.clone();
    let attacker_peer = nodes[2].peer_id();

    let craft = |seq: u64, payload: &[u8]| -> Vec<u8> {
        let env = Envelope::sign(&attacker_kp, &GENESIS, TopicKind::Tx, 0, seq, payload).unwrap();
        fortress_p2p::envelope::encode(&env)
    };

    // (a) replay: the same envelope twice — delivered once, then rejected.
    let raw = craft(1000, b"replay-me");
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), raw.clone())
        .await
        .expect("raw publish");
    let got = nodes[1]
        .wait_announcement(LONG, |p, _, src| p == b"replay-me" && src == attacker_peer)
        .await;
    assert!(got.is_some(), "first delivery should arrive");
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), raw)
        .await
        .expect("raw publish replay");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        nodes[1].count_announcements(b"replay-me"),
        0,
        "replayed envelope must not be delivered twice"
    );
    let stats = nodes[1].handle.stats().await.unwrap();
    assert!(
        stats.rejected.get("replay").copied().unwrap_or(0) >= 1,
        "victim should record a replay rejection: {:?}",
        stats.rejected
    );

    // (b) bad signature.
    let mut env = Envelope::sign(&attacker_kp, &GENESIS, TopicKind::Tx, 0, 1001, b"bad-sig")
        .unwrap();
    let mut sig = hex::decode(&env.signature).unwrap();
    sig[0] ^= 0xff;
    env.signature = hex::encode(sig);
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), fortress_p2p::envelope::encode(&env))
        .await
        .expect("raw publish bad sig");
    // (c) wrong genesis inside the envelope, on the victim's topic.
    let env = Envelope::sign(&attacker_kp, &[9u8; 32], TopicKind::Tx, 0, 1002, b"wrong-gen")
        .unwrap();
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), fortress_p2p::envelope::encode(&env))
        .await
        .expect("raw publish wrong genesis");
    // (d) consensus topic: take a valid envelope and retitle it "vote".
    // Topic parsing precedes signature verification, so this must be
    // rejected as a bad topic regardless of the signature.
    let mut env = Envelope::sign(&attacker_kp, &GENESIS, TopicKind::Tx, 0, 1003, b"vote-env")
        .unwrap();
    env.topic = "vote".to_string();
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), fortress_p2p::envelope::encode(&env))
        .await
        .expect("raw publish vote topic");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let stats = nodes[1].handle.stats().await.unwrap();
    for label in ["bad_signature", "wrong_genesis", "bad_topic"] {
        assert!(
            stats.rejected.get(label).copied().unwrap_or(0) >= 1,
            "victim should record a {label} rejection: {:?}",
            stats.rejected
        );
    }
    assert_eq!(nodes[1].count_announcements(b"bad-sig"), 0);
    assert_eq!(nodes[1].count_announcements(b"wrong-gen"), 0);
    assert_eq!(nodes[1].count_announcements(b"vote-env"), 0);

    // (e) one more hard failure (5th strike: replay, bad sig, wrong
    // genesis, bad topic, + this) bans the attacker at the victim.
    let mut env = Envelope::sign(&attacker_kp, &GENESIS, TopicKind::Tx, 0, 1004, b"bad-sig-2")
        .unwrap();
    let mut sig = hex::decode(&env.signature).unwrap();
    sig[1] ^= 0xff;
    env.signature = hex::encode(sig);
    nodes[2]
        .handle
        .publish_raw_topic(tx_topic.clone(), fortress_p2p::envelope::encode(&env))
        .await
        .expect("raw publish ban trigger");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut banned = false;
    while Instant::now() < deadline {
        if nodes[1].handle.stats().await.unwrap().banned >= 1 {
            banned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(banned, "attacker should be banned after 5 hard failures");

    // The victim is still healthy: an honest announcement gets through.
    nodes[3]
        .publish_until_ok(TopicKind::Tx, 0, b"honest-still-works", LONG)
        .await
        .expect("honest publish");
    let got = nodes[1]
        .wait_announcement(LONG, |p, _, _| p == b"honest-still-works")
        .await;
    assert!(got.is_some(), "victim should still accept honest traffic");
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flood_is_throttled_not_fatal() {
    // Victim with a tight bucket: burst 20, refill 2/s.
    let boot_kp = Keypair::generate_ed25519();
    let boot = start(test_config(&boot_kp), boot_kp).await;
    let boot_addrs = boot.bootnode_addrs();
    let mut nodes = vec![boot];

    let victim_kp = Keypair::generate_ed25519();
    let mut vcfg = test_config(&victim_kp);
    vcfg.bootnodes = boot_addrs.clone();
    vcfg.rate_burst = 20;
    vcfg.rate_per_sec = 2.0;
    nodes.push(start(vcfg, victim_kp).await);

    let attacker_kp = Keypair::generate_ed25519();
    let mut acfg = test_config(&attacker_kp);
    acfg.bootnodes = boot_addrs.clone();
    nodes.push(start(acfg, attacker_kp.clone()).await);

    let honest_kp = Keypair::generate_ed25519();
    let mut hcfg = test_config(&honest_kp);
    hcfg.bootnodes = boot_addrs;
    nodes.push(start(hcfg, honest_kp).await);

    for node in nodes.iter_mut() {
        assert!(node.wait_peers(3, LONG).await, "mesh up");
    }
    // Warm the mesh with one honest message so gossip paths exist.
    nodes[3]
        .publish_until_ok(TopicKind::Tx, 0, b"warmup", LONG)
        .await
        .expect("warmup publish");
    let _ = nodes[1]
        .wait_announcement(LONG, |p, _, _| p == b"warmup")
        .await;

    // Flood: 200 distinct valid envelopes from the attacker, as fast as
    // raw publish allows.
    let tx_topic = topic_name(&GENESIS, TopicKind::Tx);
    for seq in 2000..2200u64 {
        let env = Envelope::sign(&attacker_kp, &GENESIS, TopicKind::Tx, 0, seq, b"flood")
            .unwrap();
        let _ = nodes[2]
            .handle
            .publish_raw_topic(tx_topic.clone(), fortress_p2p::envelope::encode(&env))
            .await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let accepted = nodes[1].count_announcements(b"flood");
    let stats = nodes[1].handle.stats().await.unwrap();
    assert!(
        accepted <= 60,
        "rate limiter should cap accepted flood messages, got {accepted}"
    );
    assert!(
        stats.rate_limited >= 100,
        "victim should record heavy throttling: rate_limited={}",
        stats.rate_limited
    );
    // Still alive and accepting honest traffic.
    nodes[3]
        .publish_until_ok(TopicKind::Tx, 0, b"after-flood", LONG)
        .await
        .expect("honest publish after flood");
    let got = nodes[1]
        .wait_announcement(LONG, |p, _, _| p == b"after-flood")
        .await;
    assert!(got.is_some(), "victim should accept honest traffic after flood");
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversize_payload_rejected() {
    // All nodes get a raised gossipsub transmit size so the oversize
    // envelope reaches the envelope gate (whose cap stays 64 KiB).
    let boot_kp = Keypair::generate_ed25519();
    let mut bcfg = test_config(&boot_kp);
    bcfg.max_transmit_size = 300_000;
    let boot = start(bcfg, boot_kp).await;
    let boot_addrs = boot.bootnode_addrs();
    let mut nodes = vec![boot];

    let victim_kp = Keypair::generate_ed25519();
    let mut vcfg = test_config(&victim_kp);
    vcfg.bootnodes = boot_addrs.clone();
    vcfg.max_transmit_size = 300_000;
    nodes.push(start(vcfg, victim_kp).await);

    let attacker_kp = Keypair::generate_ed25519();
    let mut acfg = test_config(&attacker_kp);
    acfg.bootnodes = boot_addrs;
    acfg.max_transmit_size = 300_000;
    nodes.push(start(acfg, attacker_kp.clone()).await);

    for node in nodes.iter_mut() {
        assert!(node.wait_peers(2, LONG).await, "mesh up");
    }
    nodes[2]
        .publish_until_ok(TopicKind::Tx, 0, b"warmup2", LONG)
        .await
        .expect("warmup");
    let _ = nodes[1]
        .wait_announcement(LONG, |p, _, _| p == b"warmup2")
        .await;

    // Hand-craft a correctly-signed envelope whose payload exceeds the cap
    // (Envelope::sign refuses to build one).
    let payload = vec![0xabu8; MAX_PAYLOAD + 4096];
    let pubkey_bytes = attacker_kp.public().encode_protobuf();
    let bytes = Envelope::signing_bytes(&GENESIS, TopicKind::Tx, 0, 0, &pubkey_bytes, &payload);
    let sig = attacker_kp.sign(&bytes).unwrap();
    let env = Envelope {
        v: fortress_p2p::envelope::ENVELOPE_VERSION,
        genesis: hex::encode(GENESIS),
        height: 0,
        seq: 0,
        topic: "tx".into(),
        payload: hex::encode(&payload),
        peer: attacker_kp.public().to_peer_id().to_string(),
        public_key: hex::encode(pubkey_bytes),
        signature: hex::encode(sig),
    };
    nodes[2]
        .handle
        .publish_raw_topic(
            topic_name(&GENESIS, TopicKind::Tx),
            fortress_p2p::envelope::encode(&env),
        )
        .await
        .expect("raw oversize publish");
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut rejected = false;
    while Instant::now() < deadline {
        let stats = nodes[1].handle.stats().await.unwrap();
        if stats.rejected.get("oversize").copied().unwrap_or(0) >= 1 {
            rejected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(rejected, "victim should reject the oversize envelope");
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn propagation_latency_and_counts() {
    let mut nodes = start_network(4).await;
    // Warm the mesh.
    nodes[0]
        .publish_until_ok(TopicKind::Tx, 0, b"latency-warmup", LONG)
        .await
        .expect("warmup");
    for node in nodes.iter_mut().skip(1) {
        let _ = node
            .wait_announcement(LONG, |p, _, _| p == b"latency-warmup")
            .await;
    }

    const N: u64 = 20;
    let mut send_times: Vec<Instant> = Vec::new();
    for i in 0..N {
        let mut payload = i.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 100]);
        send_times.push(Instant::now());
        nodes[0]
            .handle
            .publish_tx(payload)
            .await
            .expect("latency publish");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Collect receive times per receiver.
    let mut all_latencies_ms: Vec<f64> = Vec::new();
    for node in nodes.iter_mut().skip(1) {
        let mut received: Vec<(u64, Instant)> = Vec::new();
        let deadline = Instant::now() + LONG;
        while received.len() < N as usize && Instant::now() < deadline {
            node.drain();
            let now = Instant::now();
            for ev in node.inbox.drain(..) {
                if let NodeEvent::Announcement { payload, .. } = ev {
                    if payload.len() == 108 {
                        let idx = u64::from_be_bytes(payload[..8].try_into().unwrap());
                        if idx < N {
                            received.push((idx, now));
                        }
                    }
                }
            }
            if received.len() < N as usize {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        assert_eq!(
            received.len(),
            N as usize,
            "receiver {} should get every announcement exactly once",
            node.peer_id()
        );
        for (idx, at) in received {
            all_latencies_ms.push(at.duration_since(send_times[idx as usize]).as_secs_f64() * 1000.0);
        }
    }
    all_latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median = all_latencies_ms[all_latencies_ms.len() / 2];
    let p95 = all_latencies_ms[(all_latencies_ms.len() as f64 * 0.95) as usize];
    let max = *all_latencies_ms.last().unwrap();
    println!(
        "announcement latency over {} deliveries: median {:.1} ms, p95 {:.1} ms, max {:.1} ms",
        all_latencies_ms.len(),
        median,
        p95,
        max
    );
    assert!(median < 2000.0, "median latency should be well under 2s");
    for node in nodes {
        node.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privacy_mode_fails_closed() {
    let kp = Keypair::generate_ed25519();
    let mut cfg = test_config(&kp);
    cfg.mode = Mode::Privacy;
    let res = spawn(cfg);
    assert!(
        res.is_err(),
        "privacy mode must fail closed until the Tor transport lands"
    );
}
