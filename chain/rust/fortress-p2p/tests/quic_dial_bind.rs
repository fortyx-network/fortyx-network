//! v1.7.7 regression test: dial-only QUIC UDP sockets must bind to the
//! loopback address on a loopback-only node, never 0.0.0.0.
//!
//! Drives the (vendored, patched) libp2p-quic transport directly with
//! `PortUse::New` — the dial path that needs a fresh socket (what
//! AutoNAT dial-backs use) and that bound `0.0.0.0:0` in v1.7.6 — and
//! inspects this process's own UDP sockets via /proc (Linux only).

use fortress_p2p::config::quic_dial_bind;
use futures::future::poll_fn;
use libp2p::core::transport::{DialOpts, ListenerId, PortUse, Transport, TransportEvent};
use libp2p::core::Endpoint;
use libp2p::identity::Keypair;
use libp2p::Multiaddr;
use std::collections::HashSet;
use std::pin::Pin;
use std::time::Duration;

type Quic = libp2p::quic::tokio::Transport;

/// (local ip:port strings) of UDP sockets owned by this process.
fn own_udp_sockets() -> Vec<String> {
    let mut inodes = HashSet::new();
    for fd in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        if let Ok(target) = std::fs::read_link(fd.path()) {
            let t = target.to_string_lossy().to_string();
            if let Some(rest) = t.strip_prefix("socket:[") {
                inodes.insert(rest.trim_end_matches(']').to_string());
            }
        }
    }
    let mut out = Vec::new();
    for (file, v6) in [("/proc/self/net/udp", false), ("/proc/self/net/udp6", true)] {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || !inodes.contains(cols[9]) {
                continue;
            }
            let (ip_hex, port_hex) = cols[1].split_once(':').unwrap();
            let port = u16::from_str_radix(port_hex, 16).unwrap();
            let ip = if v6 {
                if ip_hex.chars().all(|c| c == '0') { "[::]".to_string() } else { format!("[{ip_hex}]") }
            } else {
                let n = u32::from_str_radix(ip_hex, 16).unwrap();
                std::net::Ipv4Addr::from(n.to_le_bytes()).to_string()
            };
            out.push(format!("{ip}:{port}"));
        }
    }
    out
}

fn wildcard(socks: &[String]) -> Vec<String> {
    socks
        .iter()
        .filter(|s| s.starts_with("0.0.0.0:") || s.starts_with("[::]:"))
        .cloned()
        .collect()
}

async fn listener() -> (Quic, Multiaddr) {
    let kp = Keypair::generate_ed25519();
    let mut t = Quic::new(libp2p::quic::Config::new(&kp));
    t.listen_on(ListenerId::next(), "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
        .unwrap();
    let addr = poll_fn(|cx| loop {
        match Pin::new(&mut t).poll(cx) {
            std::task::Poll::Ready(TransportEvent::NewAddress { listen_addr, .. }) => {
                return std::task::Poll::Ready(listen_addr)
            }
            std::task::Poll::Ready(_) => continue,
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
    })
    .await;
    (t, addr)
}

/// Dial `addr` from `dialer` with PortUse::New while `server` accepts.
/// Returns the remote (send-back) address the server saw.
async fn connect_new_port(dialer: &mut Quic, server: &mut Quic, addr: Multiaddr) -> Multiaddr {
    let dial = dialer
        .dial(addr, DialOpts { role: Endpoint::Dialer, port_use: PortUse::New })
        .unwrap();
    let accept = async {
        let (upgrade, send_back) = poll_fn(|cx| loop {
            match Pin::new(&mut *server).poll(cx) {
                std::task::Poll::Ready(TransportEvent::Incoming { upgrade, send_back_addr, .. }) => {
                    return std::task::Poll::Ready((upgrade, send_back_addr))
                }
                std::task::Poll::Ready(_) => continue,
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        })
        .await;
        let conn = upgrade.await.expect("server-side handshake");
        (conn, send_back)
    };
    let (out, (inb, send_back)) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(dial, accept)
    })
    .await
    .expect("QUIC connection within 20s");
    let (peer_seen_by_dialer, _c1) = out.expect("dialer-side handshake");
    let (_peer, _c2) = inb;
    assert_ne!(peer_seen_by_dialer.to_string(), "");
    send_back
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_new_port_dial_binds_loopback_not_wildcard() {
    // --- v1.7.7 behaviour: loopback-only listen config -> 127.0.0.1 dial bind
    let (mut server, addr) = listener().await;
    let listen: Vec<Multiaddr> = vec![
        "/ip4/127.0.0.1/tcp/19401".parse().unwrap(),
        "/ip4/127.0.0.1/udp/19401/quic-v1".parse().unwrap(),
    ];
    let (v4, v6) = quic_dial_bind(&listen);
    let kp = Keypair::generate_ed25519();
    let mut cfg = libp2p::quic::Config::new(&kp);
    cfg.dial_bind_ipv4 = v4;
    cfg.dial_bind_ipv6 = v6;
    let mut dialer = Quic::new(cfg);
    let send_back = connect_new_port(&mut dialer, &mut server, addr.clone()).await;
    let socks = own_udp_sockets();
    eprintln!("patched: sockets={socks:?} server saw dialer at {send_back}");
    assert!(wildcard(&socks).is_empty(), "wildcard UDP bind present: {socks:?}");
    assert!(send_back.to_string().starts_with("/ip4/127.0.0.1/udp/"), "{send_back}");
    assert_ne!(send_back, addr, "dial socket must be a separate ephemeral socket");
    assert!(socks.len() >= 2, "listener + loopback dial socket expected: {socks:?}");
    drop(dialer);
    drop(server);
    tokio::time::sleep(Duration::from_millis(500)).await;

    // --- control: upstream default (None) reproduces the v1.7.6 0.0.0.0 bind
    let (mut server, addr) = listener().await;
    let kp = Keypair::generate_ed25519();
    let mut dialer = Quic::new(libp2p::quic::Config::new(&kp));
    let _ = connect_new_port(&mut dialer, &mut server, addr).await;
    let socks = own_udp_sockets();
    eprintln!("control: sockets={socks:?}");
    assert!(!wildcard(&socks).is_empty(), "control should bind 0.0.0.0: {socks:?}");
}
