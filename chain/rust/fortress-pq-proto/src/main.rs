//! fortress-pq-proto — measurement prototype for post-quantum key exchange
//! on the FORTYX P2P channel (Task P4). RESEARCH CODE ONLY.
//!
//! Subcommands:
//!   kx    raw rustls key-exchange group timings (aws-lc-rs provider)
//!   tls   full TLS 1.3 handshakes over a local socket pair, byte-counted
//!   app   application-layer handshakes: X25519 / ML-KEM-768 / hybrid
//!   auth  identity signature timings: Ed25519 / ML-DSA-65 / dual
//!   all   everything (default)
//!
//! Constructions (all published, no home-grown primitives):
//!   * TLS groups X25519, MLKEM768, X25519MLKEM768 (0x11EC) from
//!     rustls + aws-lc-rs — RFC 9954 hybrid framework / draft-ietf-tls-ecdhe-mlkem.
//!   * App-layer hybrid "concat": HKDF-SHA-256(ikm = ss_MLKEM || ss_X25519,
//!     salt = SHA-256(transcript)) — the RFC 9954 pattern at app layer.
//!   * App-layer hybrid "xwing": the `x-wing` crate (draft-connolly-cfrg-xwing-kem).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- stats

fn stats(mut samples: Vec<Duration>) -> (Duration, Duration, Duration) {
    samples.sort();
    let n = samples.len();
    let median = samples[n / 2];
    let mean = samples.iter().sum::<Duration>() / (n as u32);
    (samples[0], median, mean)
}

fn fmt_d(d: Duration) -> String {
    let us = d.as_micros();
    if us >= 1000 {
        format!("{:.2} ms", us as f64 / 1000.0)
    } else {
        format!("{us} us")
    }
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG");
    b
}

fn bench<F: FnMut()>(iters: usize, mut f: F) -> (Duration, Duration, Duration) {
    // one warm-up, then timed iterations
    f();
    let mut v = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t = Instant::now();
        f();
        v.push(t.elapsed());
    }
    stats(v)
}

// ---------------------------------------------------------------- kx (rustls groups, raw)

fn cmd_kx() {
    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::crypto::SupportedKxGroup;

    println!("== rustls raw key-exchange groups (aws-lc-rs provider) ==");
    println!("   (start = own share generation; complete = peer share -> shared secret)");
    let groups: Vec<(&str, &dyn SupportedKxGroup)> = vec![
        ("X25519", kx_group::X25519),
        ("MLKEM768", kx_group::MLKEM768),
        ("X25519MLKEM768", kx_group::X25519MLKEM768),
    ];
    for (name, group) in groups {
        // Correct rustls flow for both DH and KEM-style groups:
        // initiator start() -> share; responder start_and_complete(share)
        // -> reply share + secret; initiator complete(reply) -> secret.
        let probe = group.start().expect("start");
        let initiator_share_len = probe.pub_key().len();
        let probe_share = probe.pub_key().to_vec();
        let completed = group.start_and_complete(&probe_share).expect("start_and_complete");
        let responder_share_len = completed.pub_key.len();

        let (_, med_start, _) = bench(200, || {
            let _ = group.start().expect("start");
        });
        let (_, med_responder, _) = bench(200, || {
            let c = group.start_and_complete(&probe_share).expect("start_and_complete");
            std::hint::black_box(c.secret.secret_bytes());
        });
        let (_, med_pair, _) = bench(200, || {
            let a = group.start().expect("start");
            let pa = a.pub_key().to_vec();
            let c = group.start_and_complete(&pa).expect("start_and_complete");
            let sa = a.complete(&c.pub_key).expect("complete");
            assert_eq!(sa.secret_bytes(), c.secret.secret_bytes());
        });
        println!(
            "{name:<16} initiator-share={initiator_share_len:>5} B  responder-share={responder_share_len:>5} B  start(median)={}  responder(median)={}  full-exchange(median)={}",
            fmt_d(med_start),
            fmt_d(med_responder),
            fmt_d(med_pair)
        );
    }
    println!();
}

// ---------------------------------------------------------------- tls (full handshakes)

struct CountingStream {
    inner: std::os::unix::net::UnixStream,
    written: Arc<AtomicUsize>,
    read: Arc<AtomicUsize>,
}

impl Read for CountingStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
}

impl Write for CountingStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written.fetch_add(n, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn make_certs() -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
    rustls::pki_types::CertificateDer<'static>,
) {
    use rcgen::string::Ia5String;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
    };
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "FORTYX PQ proto CA");
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let ca_issuer = Issuer::new(ca_params, ca_key);

    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName(Ia5String::try_from("localhost").expect("san")),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "localhost");
    params.distinguished_name = dn;
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let leaf = params
        .signed_by(&leaf_key, &ca_issuer)
        .expect("leaf cert");

    let leaf_der = leaf.der().clone();
    let ca_der = ca_cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
    );
    (vec![leaf_der, ca_der.clone()], key_der, ca_der)
}

fn tls_handshake_once(
    server_cfg: Arc<rustls::ServerConfig>,
    client_cfg: Arc<rustls::ClientConfig>,
) -> (Duration, usize, usize) {
    use rustls::{ClientConnection, ServerConnection};
    let (a, b) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    a.set_nonblocking(false).unwrap();
    b.set_nonblocking(false).unwrap();
    let cw = Arc::new(AtomicUsize::new(0));
    let cr = Arc::new(AtomicUsize::new(0));
    let sw = Arc::new(AtomicUsize::new(0));
    let sr = Arc::new(AtomicUsize::new(0));
    let mut client_stream = CountingStream { inner: a, written: cw.clone(), read: cr.clone() };
    let mut server_stream = CountingStream { inner: b, written: sw.clone(), read: sr.clone() };

    let server_thread = std::thread::spawn(move || {
        let mut conn = ServerConnection::new(server_cfg).expect("server conn");
        while conn.is_handshaking() {
            conn.complete_io(&mut server_stream).expect("server io");
        }
        // read the 1-byte application probe
        conn.complete_io(&mut server_stream).expect("server io2");
        let mut buf = [0u8; 1];
        let n = conn.reader().read(&mut buf).expect("server read");
        assert_eq!(n, 1);
        (sr.load(Ordering::Relaxed), sw.load(Ordering::Relaxed))
    });

    let t = Instant::now();
    let mut conn = ClientConnection::new(
        client_cfg,
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client conn");
    while conn.is_handshaking() {
        conn.complete_io(&mut client_stream).expect("client io");
    }
    let wall = t.elapsed();
    conn.writer().write_all(b"x").expect("probe write");
    conn.complete_io(&mut client_stream).expect("client flush");
    let (s_read, s_written) = server_thread.join().expect("server thread");
    let total = cw.load(Ordering::Relaxed)
        + cr.load(Ordering::Relaxed)
        + s_written
        + s_read;
    // client->server bytes = client written; server->client = server written
    let c2s = cw.load(Ordering::Relaxed);
    let s2c = s_written;
    debug_assert!(total >= c2s + s2c);
    (wall, c2s, s2c)
}

fn cmd_tls() {
    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::pki_types::CertificateDer;
    use rustls::{ClientConfig, RootCertStore, ServerConfig};

    println!("== full TLS 1.3 handshakes (rustls + aws-lc-rs, ECDSA P-256 cert, real cert verification) ==");
    let (chain, key, ca_der) = make_certs();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der)).expect("root add");

    let cases: Vec<(&str, Vec<&'static dyn rustls::crypto::SupportedKxGroup>)> = vec![
        ("X25519", vec![kx_group::X25519]),
        ("MLKEM768", vec![kx_group::MLKEM768]),
        ("X25519MLKEM768", vec![kx_group::X25519MLKEM768]),
    ];
    const ITERS: usize = 30;
    for (name, groups) in cases {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let provider = Arc::new(provider);
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_no_client_auth()
                .with_single_cert(chain.clone(), key.clone_key())
                .expect("server cert"),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("protocol versions")
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        // warm-up + correctness
        let _ = tls_handshake_once(server_cfg.clone(), client_cfg.clone());
        let mut times = Vec::with_capacity(ITERS);
        let (mut c2s, mut s2c) = (0usize, 0usize);
        for _ in 0..ITERS {
            let (w, a, b) = tls_handshake_once(server_cfg.clone(), client_cfg.clone());
            times.push(w);
            c2s = a;
            s2c = b;
        }
        let (min, med, mean) = stats(times);
        println!(
            "{name:<16} handshake wall: min={} median={} mean={}   bytes: client->server={} server->client={} total={}",
            fmt_d(min),
            fmt_d(med),
            fmt_d(mean),
            c2s,
            s2c,
            c2s + s2c
        );
    }
    println!();
}

// ---------------------------------------------------------------- app-layer handshakes

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

fn derive_session(salt_material: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let salt = Sha256::digest(salt_material);
    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm).expect("hkdf expand");
    okm
}

struct Segments {
    prep: Vec<Duration>,
    initiator: Vec<Duration>,
    responder: Vec<Duration>,
    bytes: usize,
}

impl Segments {
    fn new(bytes: usize) -> Self {
        Self { prep: Vec::new(), initiator: Vec::new(), responder: Vec::new(), bytes }
    }
    fn report(&self, name: &str) {
        let (_, p, _) = stats(self.prep.clone());
        let (_, i, _) = stats(self.initiator.clone());
        let (_, r, _) = stats(self.responder.clone());
        let total = p + i + r;
        println!(
            "{name:<22} prep(median)={} initiator(median)={} responder(median)={} crypto-total(median)={}  flight-bytes={}",
            fmt_d(p),
            fmt_d(i),
            fmt_d(r),
            fmt_d(total),
            self.bytes
        );
    }
}

fn app_x25519(iters: usize) -> Segments {
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut seg = Segments::new(64);
    for _ in 0..iters {
        let t = Instant::now();
        let sk_r = StaticSecret::from(rand_bytes::<32>());
        let pk_r = PublicKey::from(&sk_r);
        seg.prep.push(t.elapsed());

        let t = Instant::now();
        let sk_i = StaticSecret::from(rand_bytes::<32>());
        let pk_i = PublicKey::from(&sk_i);
        let ss_i = sk_i.diffie_hellman(&pk_r);
        seg.initiator.push(t.elapsed());

        let t = Instant::now();
        let ss_r = sk_r.diffie_hellman(&pk_i);
        let mut transcript = Vec::with_capacity(64);
        transcript.extend_from_slice(pk_r.as_bytes());
        transcript.extend_from_slice(pk_i.as_bytes());
        let sess_r = derive_session(&transcript, ss_r.as_bytes(), b"FORTYX/PQ-PROTO/X25519/V1");
        let sess_i = derive_session(&transcript, ss_i.as_bytes(), b"FORTYX/PQ-PROTO/X25519/V1");
        seg.responder.push(t.elapsed());
        assert_eq!(sess_i, sess_r);
        assert!(ss_i.was_contributory() && ss_r.was_contributory());
    }
    seg
}

fn app_mlkem(iters: usize) -> Segments {
    use kem::KeyExport;
    use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
    use ml_kem::MlKem768;
    let mut seg = Segments::new(0);
    for _ in 0..iters {
        let t = Instant::now();
        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes();
        seg.prep.push(t.elapsed());

        let t = Instant::now();
        let (ct, ss_i) = ek.encapsulate();
        let ct_bytes = ct.as_slice().to_vec();
        seg.initiator.push(t.elapsed());

        let t = Instant::now();
        let ss_r = dk.decapsulate(&ct);
        let mut transcript = Vec::with_capacity(ek_bytes.len() + ct_bytes.len());
        transcript.extend_from_slice(&ek_bytes);
        transcript.extend_from_slice(&ct_bytes);
        let sess_r = derive_session(&transcript, &ss_r, b"FORTYX/PQ-PROTO/MLKEM/V1");
        let sess_i = derive_session(&transcript, &ss_i, b"FORTYX/PQ-PROTO/MLKEM/V1");
        seg.responder.push(t.elapsed());
        assert_eq!(sess_i, sess_r);
        seg.bytes = transcript.len();
    }
    seg
}

fn app_hybrid_concat(iters: usize) -> Segments {
    use kem::KeyExport;
    use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
    use ml_kem::MlKem768;
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut seg = Segments::new(0);
    for _ in 0..iters {
        let t = Instant::now();
        let (dk, ek) = MlKem768::generate_keypair();
        let ek_bytes = ek.to_bytes();
        let sk_r = StaticSecret::from(rand_bytes::<32>());
        let pk_r = PublicKey::from(&sk_r);
        seg.prep.push(t.elapsed());

        let t = Instant::now();
        let (ct, ss_m_i) = ek.encapsulate();
        let ct_bytes = ct.as_slice().to_vec();
        let sk_i = StaticSecret::from(rand_bytes::<32>());
        let pk_i = PublicKey::from(&sk_i);
        let ss_x_i = sk_i.diffie_hellman(&pk_r);
        seg.initiator.push(t.elapsed());

        let t = Instant::now();
        let ss_m_r = dk.decapsulate(&ct);
        let ss_x_r = sk_r.diffie_hellman(&pk_i);
        let mut transcript = Vec::with_capacity(ek_bytes.len() + 32 + ct_bytes.len() + 32);
        transcript.extend_from_slice(&ek_bytes);
        transcript.extend_from_slice(pk_r.as_bytes());
        transcript.extend_from_slice(&ct_bytes);
        transcript.extend_from_slice(pk_i.as_bytes());
        let mut ikm_i = Vec::with_capacity(64);
        ikm_i.extend_from_slice(&ss_m_i);
        ikm_i.extend_from_slice(ss_x_i.as_bytes());
        let mut ikm_r = Vec::with_capacity(64);
        ikm_r.extend_from_slice(&ss_m_r);
        ikm_r.extend_from_slice(ss_x_r.as_bytes());
        // RFC 9954 pattern: concatenated shared secrets into the KDF,
        // transcript-bound via the salt.
        let sess_i = derive_session(&transcript, &ikm_i, b"FORTYX/PQ-PROTO/CONCAT/V1");
        let sess_r = derive_session(&transcript, &ikm_r, b"FORTYX/PQ-PROTO/CONCAT/V1");
        seg.responder.push(t.elapsed());
        assert_eq!(sess_i, sess_r);
        seg.bytes = transcript.len();
    }
    seg
}

fn app_hybrid_xwing(iters: usize) -> Segments {
    use kem::{Decapsulate, Decapsulator, KeyExport};
    let mut seg = Segments::new(0);
    for _ in 0..iters {
        let t = Instant::now();
        let dk = x_wing::DecapsulationKey::from(rand_bytes::<32>());
        let ek = dk.encapsulation_key().clone();
        let ek_bytes = ek.to_bytes();
        seg.prep.push(t.elapsed());

        let t = Instant::now();
        let (ct, ss_i) = kem::Encapsulate::encapsulate(&ek);
        seg.initiator.push(t.elapsed());

        let t = Instant::now();
        let ss_r = dk.decapsulate(&ct);
        let mut transcript = Vec::with_capacity(ek_bytes.len() + ct.as_slice().len());
        transcript.extend_from_slice(&ek_bytes);
        transcript.extend_from_slice(ct.as_slice());
        let sess_i = derive_session(&transcript, &ss_i, b"FORTYX/PQ-PROTO/XWING/V1");
        let sess_r = derive_session(&transcript, &ss_r, b"FORTYX/PQ-PROTO/XWING/V1");
        seg.responder.push(t.elapsed());
        assert_eq!(sess_i, sess_r);
        seg.bytes = transcript.len();
    }
    seg
}

fn cmd_app() {
    println!("== application-layer handshakes (in-process, crypto segments only, no network) ==");
    app_x25519(200).report("x25519-only");
    app_mlkem(200).report("mlkem768-only");
    app_hybrid_concat(200).report("hybrid-concat (RFC9954-style)");
    app_hybrid_xwing(200).report("hybrid-xwing (draft)");

    // ML-KEM implicit rejection sanity: a tampered ciphertext must NOT
    // error and must NOT reproduce the session key (FIPS 203 behaviour).
    {
        use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
        use ml_kem::MlKem768;
        let (dk, ek) = MlKem768::generate_keypair();
        let (mut ct, ss) = ek.encapsulate();
        let good = dk.decapsulate(&ct);
        assert_eq!(ss, good);
        ct.as_mut_slice()[0] ^= 0x01;
        let bad = dk.decapsulate(&ct);
        assert_ne!(ss, bad, "tampered ciphertext must yield a different secret");
        println!("mlkem implicit-rejection check: tampered ct -> different secret, no error  [ok]");
    }
    println!();
}

// ---------------------------------------------------------------- auth signatures

fn cmd_auth() {
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier};
    use ml_dsa::{Keypair, MlDsa65, SignatureEncoding, Signer, SigningKey, Verifier};

    println!("== identity signature costs (96-byte transcript bundle as message) ==");
    let msg: Vec<u8> = (0u8..96).collect();

    // Ed25519
    let ed_sk = EdSigningKey::from_bytes(&rand_bytes::<32>());
    let ed_vk = ed_sk.verifying_key();
    let (_, ed_sign, _) = bench(500, || {
        let s = ed_sk.sign(&msg);
        std::hint::black_box(s);
    });
    let ed_sig = ed_sk.sign(&msg);
    let (_, ed_verify, _) = bench(500, || {
        ed_vk.verify(&msg, &ed_sig).expect("ed verify");
    });
    println!(
        "ed25519        pk={} B sig={} B  sign(median)={} verify(median)={}",
        ed_vk.as_bytes().len(),
        ed_sig.to_bytes().len(),
        fmt_d(ed_sign),
        fmt_d(ed_verify)
    );

    // ML-DSA-65
    let seed = rand_bytes::<32>();
    let ml_sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let ml_vk = ml_sk.verifying_key();
    let (_, ml_sign, _) = bench(100, || {
        let s = ml_sk.sign(&msg);
        std::hint::black_box(s);
    });
    let ml_sig = ml_sk.sign(&msg);
    let (_, ml_verify, _) = bench(100, || {
        ml_vk.verify(&msg, &ml_sig).expect("ml verify");
    });
    println!(
        "ml-dsa-65      pk={} B sig={} B  sign(median)={} verify(median)={}",
        ml_vk.encode().len(),
        ml_sig.to_bytes().len(),
        fmt_d(ml_sign),
        fmt_d(ml_verify)
    );

    // Dual attestation (option (a) in the report): both signatures over
    // the same transcript, both verified.
    let (_, dual_sign, _) = bench(100, || {
        let a = ed_sk.sign(&msg);
        let b = ml_sk.sign(&msg);
        std::hint::black_box((a, b));
    });
    let (_, dual_verify, _) = bench(100, || {
        ed_vk.verify(&msg, &ed_sig).expect("ed verify");
        ml_vk.verify(&msg, &ml_sig).expect("ml verify");
    });
    println!(
        "dual (ed+ml)   sig-bytes={} B (+pk 1952 B carried in record)  sign(median)={} verify(median)={}",
        ed_sig.to_bytes().len() + ml_sig.to_bytes().len(),
        fmt_d(dual_sign),
        fmt_d(dual_verify)
    );
    println!();
}

// ---------------------------------------------------------------- main

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "all".to_string());
    println!(
        "fortress-pq-proto (research prototype) — parallelism available: {}",
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0)
    );
    match arg.as_str() {
        "kx" => cmd_kx(),
        "tls" => cmd_tls(),
        "app" => cmd_app(),
        "auth" => cmd_auth(),
        "all" => {
            cmd_kx();
            cmd_tls();
            cmd_app();
            cmd_auth();
        }
        other => {
            eprintln!("unknown subcommand: {other} (expected kx|tls|app|auth|all)");
            std::process::exit(2);
        }
    }
}
