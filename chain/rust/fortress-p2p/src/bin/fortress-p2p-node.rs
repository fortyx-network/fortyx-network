//! Standalone public-plane node for devnets and integration tests.
//!
//! Configuration is via `FORTYX_P2P_*` environment variables (see
//! `fortress_p2p::Config::from_env`). With `FORTYX_P2P=off` (the default)
//! the binary prints that the overlay is disabled and exits successfully.
//!
//! When running, it prints JSON lines to stdout:
//! `{"event":"listening","addr":...}`, `{"event":"peer",...}`,
//! `{"event":"announcement","peer":...,"topic":"tx","height":0,"seq":0,"payload":"<hex>"}`.
//!
//! Commands on stdin, one per line:
//! `tx <hex-payload>`, `block <height> <hex-payload>`, `peers`, `stats`,
//! `quit`, plus two negative-path testing commands (the integration
//! matrix's injection surface): `raw <topic> <hex-data>` publishes raw
//! bytes to an arbitrary topic via `publish_raw_topic`, and
//! `envelope <genesis-hex> <tx|block> <height> <seq> <hex-payload>`
//! prints (without publishing) a signed envelope built with this
//! node's own keypair, so a test can replay it verbatim or build one
//! for a foreign genesis.

use fortress_p2p::envelope::{encode, Envelope};
use fortress_p2p::{Config, NodeEvent, TopicKind};
use libp2p::identity::Keypair;
use tokio::io::{AsyncBufReadExt, BufReader};

#[tokio::main]
async fn main() {
    let mut cfg = match Config::from_env() {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("fortress-p2p: FORTYX_P2P=off — public plane disabled, exiting");
            return;
        }
        Err(e) => {
            eprintln!("fortress-p2p: configuration error: {e}");
            std::process::exit(2);
        }
    };
    // Pin the keypair in the binary so the `envelope` command can
    // build envelopes authored by this same node identity.
    let keypair = Keypair::generate_ed25519();
    cfg.keypair = Some(keypair.clone());
    let (handle, mut events, _join) = match fortress_p2p::spawn(cfg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("fortress-p2p: failed to start: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "{}",
        serde_json::json!({"event":"started","peer": handle.peer_id().to_string()})
    );

    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            ev = events.recv() => {
                match ev {
                    Some(NodeEvent::Listening(addr)) => {
                        println!("{}", serde_json::json!({"event":"listening","addr": addr.to_string()}));
                    }
                    Some(NodeEvent::PeerConnected(p)) => {
                        println!("{}", serde_json::json!({"event":"peer_connected","peer": p.to_string()}));
                    }
                    Some(NodeEvent::PeerDisconnected(p)) => {
                        println!("{}", serde_json::json!({"event":"peer_disconnected","peer": p.to_string()}));
                    }
                    Some(NodeEvent::PeerDiscovered(p)) => {
                        println!("{}", serde_json::json!({"event":"peer_discovered","peer": p.to_string()}));
                    }
                    Some(NodeEvent::PeerBanned { peer, strikes }) => {
                        println!("{}", serde_json::json!({"event":"peer_banned","peer": peer.to_string(),"strikes": strikes}));
                    }
                    Some(NodeEvent::Announcement { peer, topic, height, seq, payload }) => {
                        println!("{}", serde_json::json!({
                            "event":"announcement","peer": peer.to_string(),
                            "topic": topic.as_str(),"height": height,"seq": seq,
                            "payload": hex::encode(&payload)}));
                    }
                    Some(NodeEvent::StemForwarded { from, to, payload }) => {
                        println!("{}", serde_json::json!({
                            "event":"stem_forwarded",
                            "from": from.map(|p| p.to_string()),
                            "to": to.to_string(),
                            "payload": hex::encode(&payload)}));
                    }
                    Some(NodeEvent::StemReceived { from, payload }) => {
                        println!("{}", serde_json::json!({
                            "event":"stem_received","from": from.to_string(),
                            "payload": hex::encode(&payload)}));
                    }
                    Some(NodeEvent::StemFluffed { payload, embargo }) => {
                        println!("{}", serde_json::json!({
                            "event":"stem_fluffed","embargo": embargo,
                            "payload": hex::encode(&payload)}));
                    }
                    None => break,
                }
            }
            line = stdin.next_line() => {
                match line {
                    Ok(Some(l)) => {
                        let parts: Vec<&str> = l.split_whitespace().collect();
                        match parts.as_slice() {
                            ["quit"] => break,
                            ["peers"] => match handle.peers().await {
                                Ok(ps) => println!("{}", serde_json::json!({
                                    "event":"peers",
                                    "peers": ps.iter().map(|p| p.to_string()).collect::<Vec<_>>() })),
                                Err(e) => eprintln!("peers: {e}"),
                            },
                            ["stats"] => match handle.stats().await {
                                Ok(s) => println!("{}", serde_json::json!({
                                    "event":"stats","accepted": s.accepted,
                                    "rate_limited": s.rate_limited,"published": s.published,
                                    "banned": s.banned,"connected_peers": s.connected_peers,
                                    "stem_sent": s.stem_sent,"stem_received": s.stem_received,
                                    "stem_fluffed": s.stem_fluffed,
                                    "embargo_fluffed": s.embargo_fluffed,
                                    "stem_duplicates": s.stem_duplicates,
                                    "rejected": s.rejected })),
                                Err(e) => eprintln!("stats: {e}"),
                            },
                            ["tx", payload_hex] => {
                                match hex::decode(payload_hex) {
                                    Ok(p) => if let Err(e) = handle.publish_tx(p).await {
                                        eprintln!("publish tx: {e}");
                                    },
                                    Err(e) => eprintln!("bad hex payload: {e}"),
                                }
                            }
                            ["block", height, payload_hex] => {
                                let h: u64 = height.parse().unwrap_or(0);
                                match hex::decode(payload_hex) {
                                    Ok(p) => if let Err(e) = handle.publish_block(h, p).await {
                                        eprintln!("publish block: {e}");
                                    },
                                    Err(e) => eprintln!("bad hex payload: {e}"),
                                }
                            }
                            ["raw", topic, data_hex] => {
                                match hex::decode(data_hex) {
                                    Ok(d) => if let Err(e) =
                                        handle.publish_raw_topic(topic.to_string(), d).await
                                    {
                                        eprintln!("publish raw: {e}");
                                    },
                                    Err(e) => eprintln!("bad hex data: {e}"),
                                }
                            }
                            ["envelope", genesis_hex, kind, height, seq, payload_hex] => {
                                let built = (|| -> Result<String, String> {
                                    let g = hex::decode(genesis_hex)
                                        .map_err(|e| format!("bad genesis hex: {e}"))?;
                                    if g.len() != 32 {
                                        return Err("genesis must be 32 bytes".to_string());
                                    }
                                    let mut genesis = [0u8; 32];
                                    genesis.copy_from_slice(&g);
                                    let kind = match *kind {
                                        "tx" => TopicKind::Tx,
                                        "block" => TopicKind::Block,
                                        other => {
                                            return Err(format!("unknown kind {other}"))
                                        }
                                    };
                                    let height: u64 =
                                        height.parse().map_err(|e| format!("height: {e}"))?;
                                    let seq: u64 =
                                        seq.parse().map_err(|e| format!("seq: {e}"))?;
                                    let payload = hex::decode(payload_hex)
                                        .map_err(|e| format!("bad payload hex: {e}"))?;
                                    let env = Envelope::sign(
                                        &keypair, &genesis, kind, height, seq, &payload,
                                    )?;
                                    Ok(hex::encode(encode(&env)))
                                })();
                                match built {
                                    Ok(data) => println!(
                                        "{}",
                                        serde_json::json!({"event":"envelope","data": data})
                                    ),
                                    Err(e) => eprintln!("envelope: {e}"),
                                }
                            }
                            [] => {}
                            _ => eprintln!("unknown command: {l}"),
                        }
                    }
                    _ => break, // stdin closed
                }
            }
        }
    }
    let _ = handle.shutdown().await;
}
