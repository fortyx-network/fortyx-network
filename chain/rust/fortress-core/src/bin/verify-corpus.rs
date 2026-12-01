//! Phase 1 equivalence harness (lab only): differential corpus for
//! `fortress_core::crypto::verify` across the four cache-mode
//! combinations (result cache on/off x decoded-key cache on/off).
//!
//! Every mode runs the identical call sequence — valid signatures,
//! tampered signatures, wrong keys, malformed encodings, boundary
//! message lengths, hex case variants, PEM variants, plus two cache
//! overflow phases (>4096 entries) — and the harness asserts that all
//! modes return identical verdicts and that every case with a known
//! expected verdict matches it. Timing loops (repeat-pass hits and
//! fresh-pair verifies) are reported per mode for the record.
//!
//! Usage: verify-corpus <output.json>

use fortress_core::crypto;
use fortress_core::json::sha3_256;
use std::time::Instant;

const ML_OID_TLV: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];
const SLH_OID_TLV: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14,
];

// ---------------------------------------------------------------------------
// Encoding helpers (DER / PEM / base64) for building wire-format keys.
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let be = len.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap();
    let mag = &be[first..];
    let mut out = vec![0x80 | mag.len() as u8];
    out.extend_from_slice(mag);
    out
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn spki_der(oid_tlv: &[u8], raw_key: &[u8]) -> Vec<u8> {
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(raw_key);
    let mut alg = Vec::new();
    alg.extend_from_slice(oid_tlv);
    let mut body = tlv(0x30, &alg);
    body.extend_from_slice(&tlv(0x03, &bit_string));
    tlv(0x30, &body)
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn pem_wrap(der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

fn spki_pem_hex(oid_tlv: &[u8], raw_key: &[u8]) -> String {
    hex::encode(pem_wrap(&spki_der(oid_tlv, raw_key)).as_bytes())
}

// ---------------------------------------------------------------------------
// Deterministic key material.
// ---------------------------------------------------------------------------

fn seed(tag: &str) -> [u8; 32] {
    sha3_256(tag.as_bytes())
}

struct MlKey {
    public_hex: String,
    sk: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

fn ml_key(tag: &str) -> MlKey {
    use ml_dsa::Keypair;
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed(tag).into());
    let vk = sk.verifying_key();
    let raw: [u8; 1952] = vk.encode().as_slice().try_into().unwrap();
    MlKey {
        public_hex: spki_pem_hex(ML_OID_TLV, &raw),
        sk,
    }
}

fn ml_sign(key: &MlKey, msg: &[u8]) -> String {
    use ml_dsa::{SignatureEncoding, Signer};
    let sig = key.sk.sign(msg);
    hex::encode(sig.to_bytes().as_slice())
}

// ---------------------------------------------------------------------------
// Corpus.
// ---------------------------------------------------------------------------

struct Case {
    id: &'static str,
    alg: String,
    public_hex: String,
    message: Vec<u8>,
    signature_hex: String,
    expected: Option<bool>,
}

fn case(
    id: &'static str,
    alg: &str,
    public_hex: String,
    message: Vec<u8>,
    signature_hex: String,
    expected: Option<bool>,
) -> Case {
    Case {
        id,
        alg: alg.to_string(),
        public_hex,
        message,
        signature_hex,
        expected,
    }
}

fn build_corpus() -> (Vec<Case>, Vec<(String, Vec<u8>, String)>, Vec<(String, Vec<u8>, String)>) {
    let k1 = ml_key("corpus-k1");
    let k2 = ml_key("corpus-k2");
    let k3 = ml_key("corpus-k3");
    let msg_a = b"phase1 corpus message A".to_vec();
    let msg_b = b"phase1 corpus message B (different)".to_vec();
    let sig_a1 = ml_sign(&k1, &msg_a);
    let mut cases: Vec<Case> = Vec::new();

    cases.push(case("ml-valid-basic", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), sig_a1.clone(), Some(true)));
    cases.push(case("ml-valid-empty-msg", crypto::PQC, k1.public_hex.clone(), Vec::new(), ml_sign(&k1, &[]), Some(true)));
    cases.push(case("ml-valid-300b", crypto::PQC, k1.public_hex.clone(), vec![7u8; 300], ml_sign(&k1, &vec![7u8; 300]), Some(true)));
    cases.push(case("ml-valid-100kb", crypto::PQC, k1.public_hex.clone(), vec![9u8; 100_000], ml_sign(&k1, &vec![9u8; 100_000]), Some(true)));
    cases.push(case("ml-valid-k2", crypto::PQC, k2.public_hex.clone(), msg_a.clone(), ml_sign(&k2, &msg_a), Some(true)));
    // Tampered signature: flip one bit in the middle.
    let mut tampered = hex::decode(&sig_a1).unwrap();
    tampered[1000] ^= 0x01;
    cases.push(case("ml-tampered-sig", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), hex::encode(&tampered), Some(false)));
    cases.push(case("ml-sig-of-other-msg", crypto::PQC, k1.public_hex.clone(), msg_b.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-wrong-key", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), ml_sign(&k2, &msg_a), Some(false)));
    let sig_bytes = hex::decode(&sig_a1).unwrap();
    cases.push(case("ml-sig-truncated", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), hex::encode(&sig_bytes[..3308]), Some(false)));
    let mut extended = sig_bytes.clone();
    extended.push(0);
    cases.push(case("ml-sig-extended", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), hex::encode(&extended), Some(false)));
    cases.push(case("ml-sig-all-zero", crypto::PQC, k1.public_hex.clone(), msg_a.clone(), hex::encode(vec![0u8; 3309]), Some(false)));
    // Wrong OID in the SPKI (SLH OID around an ML-DSA key).
    {
        use ml_dsa::Keypair;
        let vk = k1.sk.verifying_key();
        let raw: [u8; 1952] = vk.encode().as_slice().try_into().unwrap();
        cases.push(case("ml-wrong-oid", crypto::PQC, spki_pem_hex(SLH_OID_TLV, &raw), msg_a.clone(), sig_a1.clone(), Some(false)));
    }
    // Corrupted base64 in the PEM body.
    {
        let pem = String::from_utf8(hex::decode(&k1.public_hex).unwrap()).unwrap();
        let mut chars: Vec<char> = pem.chars().collect();
        let pos = pem.find('\n').unwrap() + 5;
        chars[pos] = '!';
        let corrupted: String = chars.into_iter().collect();
        cases.push(case("ml-corrupt-base64", crypto::PQC, hex::encode(corrupted.as_bytes()), msg_a.clone(), sig_a1.clone(), Some(false)));
    }
    // Raw key bytes instead of a PEM.
    {
        use ml_dsa::Keypair;
        let vk = k1.sk.verifying_key();
        let raw: [u8; 1952] = vk.encode().as_slice().try_into().unwrap();
        cases.push(case("ml-raw-not-pem", crypto::PQC, hex::encode(raw), msg_a.clone(), sig_a1.clone(), Some(false)));
    }
    cases.push(case("ml-empty-public", crypto::PQC, String::new(), msg_a.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-nonhex-public", crypto::PQC, "zz".repeat(100), msg_a.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-oddhex-public", crypto::PQC, "abc".to_string(), msg_a.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-uppercase-hex", crypto::PQC, k1.public_hex.to_uppercase(), msg_a.clone(), sig_a1.to_uppercase(), Some(true)));
    // Message length boundary: exactly 2,000,000 is admissible.
    let big = vec![5u8; 2_000_000];
    let big_sig = ml_sign(&k1, &big);
    cases.push(case("ml-msg-2m-exact", crypto::PQC, k1.public_hex.clone(), big.clone(), big_sig.clone(), Some(true)));
    let mut over = big.clone();
    over.push(5);
    cases.push(case("ml-msg-2m-plus-1", crypto::PQC, k1.public_hex.clone(), over, big_sig, Some(false)));
    cases.push(case("ml-unknown-alg", "ML-DSA-87", k1.public_hex.clone(), msg_a.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-lowercase-alg", "ml-dsa-65", k1.public_hex.clone(), msg_a.clone(), sig_a1.clone(), Some(false)));
    cases.push(case("ml-as-ed25519", crypto::DEMO, k1.public_hex.clone(), msg_a.clone(), sig_a1.clone(), Some(false)));
    // PEM whitespace variants (verdict must agree across modes; the
    // reference behaviour accepts them, so expected = true).
    {
        let der = spki_der(ML_OID_TLV, {
            use ml_dsa::Keypair;
            let vk = k3.sk.verifying_key();
            let raw: [u8; 1952] = vk.encode().as_slice().try_into().unwrap();
            &raw.clone()
        });
        let sig3 = ml_sign(&k3, &msg_a);
        let pem = pem_wrap(&der);
        let crlf = pem.replace('\n', "\r\n");
        cases.push(case("ml-pem-crlf", crypto::PQC, hex::encode(crlf.as_bytes()), msg_a.clone(), sig3.clone(), Some(true)));
        let mut spaced = String::from("-----BEGIN PUBLIC KEY-----\n");
        for chunk in base64_encode(&der).as_bytes().chunks(16) {
            spaced.push_str(std::str::from_utf8(chunk).unwrap());
            spaced.push(' ');
        }
        spaced.push_str("\n-----END PUBLIC KEY-----");
        cases.push(case("ml-pem-spaces-no-trailing-nl", crypto::PQC, hex::encode(spaced.as_bytes()), msg_a.clone(), sig3, Some(true)));
    }
    // Ed25519.
    {
        use ed25519_dalek::{Signer, SigningKey};
        let esk = SigningKey::from_bytes(&seed("corpus-ed1"));
        let epk = esk.verifying_key().to_bytes();
        let esig = esk.sign(&msg_a);
        cases.push(case("ed-valid", crypto::DEMO, hex::encode(epk), msg_a.clone(), hex::encode(esig.to_bytes()), Some(true)));
        let mut et = esig.to_bytes();
        et[10] ^= 0x02;
        cases.push(case("ed-tampered", crypto::DEMO, hex::encode(epk), msg_a.clone(), hex::encode(et), Some(false)));
        cases.push(case("ed-wrong-msg", crypto::DEMO, hex::encode(epk), msg_b.clone(), hex::encode(esig.to_bytes()), Some(false)));
        cases.push(case("ed-short-public", crypto::DEMO, hex::encode(&epk[..31]), msg_a.clone(), hex::encode(esig.to_bytes()), Some(false)));
    }
    // SLH-DSA-SHA2-128s (one valid + one tampered; signing is slow).
    // Key generation needs a CryptoRng: a deterministic splitmix64
    // stream suffices for test material.
    {
        use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
        use slh_dsa::signature::Signer as SlhSigner;
        struct DetRng(u64);
        impl DetRng {
            fn next_raw(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
        }
        impl TryRng for DetRng {
            type Error = Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Infallible> {
                Ok(self.next_raw() as u32)
            }
            fn try_next_u64(&mut self) -> Result<u64, Infallible> {
                Ok(self.next_raw())
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
                for chunk in dst.chunks_mut(8) {
                    let b = self.next_raw().to_le_bytes();
                    chunk.copy_from_slice(&b[..chunk.len()]);
                }
                Ok(())
            }
        }
        impl TryCryptoRng for DetRng {}
        let mut rng = DetRng(0x51D5_0000_0000_0001);
        let ssk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::new(&mut rng);
        let svk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_128s> = ssk.as_ref();
        let spk_raw = svk.to_bytes();
        let spublic = spki_pem_hex(SLH_OID_TLV, spk_raw.as_slice());
        let ssig = ssk.sign(&msg_a);
        let ssig_bytes = ssig.to_bytes();
        cases.push(case("slh-valid", crypto::SLH, spublic.clone(), msg_a.clone(), hex::encode(ssig_bytes.as_slice()), Some(true)));
        let mut st = ssig_bytes.as_slice().to_vec();
        st[100] ^= 0x01;
        cases.push(case("slh-tampered", crypto::SLH, spublic, msg_a.clone(), hex::encode(&st), Some(false)));
    }

    // Overflow material: >4096 distinct messages under k1 (result cache)
    // and >4096 distinct keys with one message each (key cache).
    let mut overflow_msgs: Vec<(String, Vec<u8>, String)> = Vec::new();
    for i in 0..4200u32 {
        let m = format!("overflow-msg-{i}").into_bytes();
        let s = ml_sign(&k1, &m);
        overflow_msgs.push((k1.public_hex.clone(), m, s));
    }
    let mut overflow_keys: Vec<(String, Vec<u8>, String)> = Vec::new();
    for i in 0..4200u32 {
        let kk = ml_key(&format!("overflow-key-{i}"));
        let s = ml_sign(&kk, &msg_a);
        overflow_keys.push((kk.public_hex.clone(), msg_a.clone(), s));
    }
    (cases, overflow_msgs, overflow_keys)
}

// ---------------------------------------------------------------------------
// Runner.
// ---------------------------------------------------------------------------

fn run_sequence(
    cases: &[Case],
    overflow_msgs: &[(String, Vec<u8>, String)],
    overflow_keys: &[(String, Vec<u8>, String)],
) -> Vec<bool> {
    let mut out: Vec<bool> = Vec::new();
    let call = |c: &Case, out: &mut Vec<bool>| {
        out.push(crypto::verify(&c.alg, &c.public_hex, &c.message, &c.signature_hex));
    };
    for c in cases {
        call(c, &mut out);
    }
    for c in cases {
        call(c, &mut out);
    }
    for c in cases {
        for _ in 0..3 {
            call(c, &mut out);
        }
    }
    for (pk, m, s) in overflow_msgs {
        out.push(crypto::verify(crypto::PQC, pk, m, s));
    }
    for c in cases.iter().take(10) {
        call(c, &mut out);
    }
    for (pk, m, s) in overflow_keys {
        out.push(crypto::verify(crypto::PQC, pk, m, s));
    }
    call(&cases[0], &mut out);
    out
}

fn timed<F: FnMut()>(rounds: usize, mut f: F) -> f64 {
    let mut samples: Vec<f64> = Vec::new();
    for _ in 0..rounds {
        let t = Instant::now();
        f();
        samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

fn main() {
    let out_path = std::env::args().nth(1).expect("usage: verify-corpus <output.json>");
    let (cases, overflow_msgs, overflow_keys) = build_corpus();
    // Fresh-pair material for the key-cache timing (distinct messages
    // under k1/k2 so the result cache cannot serve them).
    let k1 = ml_key("corpus-k1");
    let k2 = ml_key("corpus-k2");
    let mut fresh: Vec<(String, Vec<u8>, String)> = Vec::new();
    for i in 0..300u32 {
        let key = if i % 2 == 0 { &k1 } else { &k2 };
        let m = format!("fresh-pair-{i}").into_bytes();
        let s = ml_sign(key, &m);
        fresh.push((key.public_hex.clone(), m, s));
    }
    let valid_ml: Vec<&Case> = cases
        .iter()
        .filter(|c| c.expected == Some(true) && c.alg == crypto::PQC && c.message.len() < 10_000)
        .collect();

    let modes = [
        ("result_on_key_on", true, true),
        ("result_on_key_off", true, false),
        ("result_off_key_on", false, true),
        ("result_off_key_off", false, false),
    ];
    let mut report = serde_json::Map::new();
    let mut reference: Option<Vec<bool>> = None;
    let mut all_ok = true;
    for (name, result_on, key_on) in modes {
        crypto::set_result_cache_enabled(result_on);
        crypto::set_key_cache_enabled(key_on);
        crypto::clear_verification_cache();
        let results = run_sequence(&cases, &overflow_msgs, &overflow_keys);
        // Expected-verdict check on the first pass segment.
        let mut mismatches: Vec<String> = Vec::new();
        for (i, c) in cases.iter().enumerate() {
            if let Some(exp) = c.expected {
                if results[i] != exp {
                    mismatches.push(format!("{}: expected {exp}, got {}", c.id, results[i]));
                }
            }
        }
        // Timings (after the sequence, caches in their natural state).
        let repeat_ms = timed(5, || {
            for _ in 0..100 {
                for c in &valid_ml {
                    let r = crypto::verify(&c.alg, &c.public_hex, &c.message, &c.signature_hex);
                    std::hint::black_box(r);
                }
            }
        });
        let fresh_ms = if !result_on {
            crypto::clear_verification_cache();
            Some(timed(3, || {
                for (pk, m, s) in &fresh {
                    let r = crypto::verify(crypto::PQC, pk, m, s);
                    std::hint::black_box(r);
                }
            }))
        } else {
            None
        };
        let digest = {
            let bytes: Vec<u8> = results.iter().map(|b| *b as u8).collect();
            hex::encode(sha3_256(&bytes))
        };
        if let Some(r) = &reference {
            if *r != results {
                all_ok = false;
            }
        } else {
            reference = Some(results.clone());
        }
        if !mismatches.is_empty() {
            all_ok = false;
        }
        report.insert(
            name.to_string(),
            serde_json::json!({
                "calls": results.len(),
                "results_sha3_256": digest,
                "expected_mismatches": mismatches,
                "repeat_pass_ms_median": repeat_ms,
                "fresh_pairs_300_ms_median": fresh_ms,
            }),
        );
        eprintln!("mode {name}: {} calls, digest {digest}", results.len());
    }
    report.insert(
        "verdict".to_string(),
        serde_json::json!(if all_ok { "PASS" } else { "FAIL" }),
    );
    std::fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!("verdict: {}", if all_ok { "PASS" } else { "FAIL" });
    std::process::exit(if all_ok { 0 } else { 1 });
}
