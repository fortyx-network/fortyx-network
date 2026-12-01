//! Signature handling, byte-compatible with `fortress/crypto.py`.
//!
//! Algorithms (same wire names):
//! - `ed25519-demo` — Ed25519 via `ed25519-dalek` (NOT post-quantum).
//! - `ML-DSA-65` — FIPS 204 via the RustCrypto `ml-dsa` crate (pure Rust).
//!   Cross-verified both directions against the Python engines
//!   (pqcrypto / dilithium-py / OpenSSL EVP): see
//!   docs/RUST_CORE_DESIGN_20261117.md and the differential harness.
//! - `SLH-DSA-SHA2-128s` — FIPS 205 via the RustCrypto `slh-dsa` crate.
//!   Cross-verified against the Python pqcrypto engine.
//! - `ECDSA-secp256k1` — ECDSA over secp256k1 via `k256` (NOT
//!   post-quantum; design: docs/NATIVE_ECDSA_DESIGN_20261128.md).
//!   Public keys are the 33-byte compressed SEC1 point (hex), private
//!   keys the 32-byte scalar (hex), signatures 64-byte r||s (hex) with
//!   low-s enforced. Consensus use is gated by the genesis flag
//!   `ecdsa_mode` (see core.rs); this module is the scheme library.
//!
//! Public keys arrive as hex strings exactly as in Python: raw 32 bytes
//! for Ed25519, hex of the PEM (SPKI) text for the PQ schemes.

use crate::json::sha3_256;
use crate::Reject;

pub const DEMO: &str = "ed25519-demo";
pub const PQC: &str = "ML-DSA-65";
pub const SLH: &str = "SLH-DSA-SHA2-128s";
pub const ECDSA: &str = "ECDSA-secp256k1";
pub const SUPPORTED: [&str; 4] = [DEMO, PQC, SLH, ECDSA];

pub const ECDSA_PK_LEN: usize = 33;
pub const ECDSA_SK_LEN: usize = 32;
pub const ECDSA_SIG_LEN: usize = 64;
/// Half the secp256k1 group order; a signature is low-s iff s <= this.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

const ML_DSA_65_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const SLH_DSA_OID: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];
pub const ML_DSA_PK_LEN: usize = 1952;
pub const ML_DSA_SIG_LEN: usize = 3309;
pub const SLH_PK_LEN: usize = 32;
pub const SLH_SK_LEN: usize = 64;

/// `fortress.crypto.address`: "fort1" + sha3_256(alg || ":" || raw_pubkey)[..40].
/// The raw public key is the hex-decoded `public_key` string (raw bytes for
/// Ed25519, PEM text bytes for PQ). Raises (Python ValueError) on malformed
/// input; callers convert to Reject exactly where Python does.
pub fn address(algorithm: &str, public_key_hex: &str) -> Result<String, Reject> {
    if !SUPPORTED.contains(&algorithm) {
        return Err(Reject::new("unsupported signature algorithm"));
    }
    let raw = hex::decode(public_key_hex).map_err(|_| Reject::new("invalid public key length"))?;
    if raw.is_empty() || raw.len() > 8192 {
        return Err(Reject::new("invalid public key length"));
    }
    if algorithm == DEMO && raw.len() != 32 {
        return Err(Reject::new("invalid Ed25519 public key length"));
    }
    if algorithm == ECDSA
        && !(raw.len() == ECDSA_PK_LEN && (raw[0] == 0x02 || raw[0] == 0x03))
    {
        return Err(Reject::new("invalid ECDSA public key encoding"));
    }
    if (algorithm == PQC || algorithm == SLH)
        && !(raw.starts_with(b"-----BEGIN PUBLIC KEY-----\n")
            && trim_ascii_end(&raw).ends_with(b"-----END PUBLIC KEY-----"))
    {
        return Err(Reject::new("invalid PQ public key encoding"));
    }
    let mut data = Vec::with_capacity(algorithm.len() + 1 + raw.len());
    data.extend_from_slice(algorithm.as_bytes());
    data.push(b':');
    data.extend_from_slice(&raw);
    Ok(format!("fort1{}", hex::encode(&sha3_256(&data)[..20])))
}

fn trim_ascii_end(data: &[u8]) -> &[u8] {
    // Python bytes.rstrip() strips ASCII whitespace.
    let mut end = data.len();
    while end > 0 && matches!(data[end - 1], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        end -= 1;
    }
    &data[..end]
}

// ---------------------------------------------------------------------------
// Minimal PEM / DER handling (only the SPKI / PKCS#8 constructs pq_lib uses).
// ---------------------------------------------------------------------------

fn pem_decode(pem: &[u8], label: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text.find(&end)?;
    if stop < start {
        return None;
    }
    let body: String = text[start..stop].chars().filter(|c| !c.is_whitespace()).collect();
    base64_decode(&body)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut nbits = 0u32;
    for ch in s.bytes() {
        if ch == b'=' {
            break;
        }
        let v = table[ch as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

fn read_tlv(buf: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    if pos + 2 > buf.len() {
        return None;
    }
    let tag = buf[pos];
    let first = buf[pos + 1];
    let (len, mut i) = if first < 0x80 {
        (first as usize, pos + 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || pos + 2 + n > buf.len() {
            return None;
        }
        let mut v = 0usize;
        for k in 0..n {
            v = (v << 8) | buf[pos + 2 + k] as usize;
        }
        (v, pos + 2 + n)
    };
    if i + len > buf.len() {
        return None;
    }
    Some((tag, &buf[i..i + len], i + len))
}

/// Extract the raw public key from an SPKI PEM, checking the algorithm OID
/// (mirrors pq_lib.public_raw_from_pem, including the length check).
fn spki_raw(algorithm: &str, public_pem: &[u8]) -> Option<Vec<u8>> {
    let (oid, expected) = if algorithm == PQC {
        (ML_DSA_65_OID, ML_DSA_PK_LEN)
    } else {
        (SLH_DSA_OID, SLH_PK_LEN)
    };
    let der = pem_decode(public_pem, "PUBLIC KEY")?;
    let (tag, outer, end) = read_tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    // _parse_spki: the AlgorithmIdentifier SEQUENCE's content must be
    // exactly the algorithm OID TLV.
    let (tag, alg_content, pos) = read_tlv(outer, 0)?;
    if tag != 0x30 || alg_content != oid {
        return None;
    }
    let (tag, bits, end) = read_tlv(outer, pos)?;
    if tag != 0x03 || end != outer.len() || bits.is_empty() || bits[0] != 0 {
        return None;
    }
    let raw = &bits[1..];
    if raw.len() != expected {
        return None;
    }
    Some(raw.to_vec())
}

fn alg_content_matches(outer: &[u8], oid_tlv: &[u8]) -> bool {
    match read_tlv(outer, 0) {
        Some((tag, content, _)) => tag == 0x30 && content == oid_tlv,
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Verify / sign.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Verify caches (performance-only).
//
// Two bounded LRU caches sit in front of the (unchanged) verification
// logic:
//
// 1. A *positive-only* result cache, mirroring `fortress.crypto`'s
//    _POSITIVE_VERIFY_CACHE (capacity 4096, LRU). Cache keys cover the
//    exact algorithm, public key and signature plus SHA3-256 of the
//    signed message; only a signature independently checked as valid is
//    inserted. The cache is performance-only: disabling it cannot change
//    whether anything is accepted. (Stage-2 addition: without it, a Rust
//    node re-verifies every transaction signature at every protocol
//    stage, which the Python nodes do not.)
//    Phase 1: the key is four fixed-size SHA3-256 digests (of the
//    algorithm name, of the public-key hex text, of the signature hex
//    text, and of the message). Hex encoding is injective, so digesting
//    the hex text keys the same space as digesting the decoded bytes,
//    while a lookup no longer hex-decodes ~12 KB before it can run.
//    Recency is an arena-linked list (`LruCache`), so a hit is O(1)
//    instead of a linear scan over up to 4096 queued keys.
//
// 2. QW1a: a decoded ML-DSA verifying-key cache (capacity 4096, LRU),
//    keyed by the raw public key bytes. `VerifyingKey::decode` runs
//    ExpandA — measured at ~50% of one ML-DSA verification — and its
//    output is a pure function of the raw key bytes, so reuse cannot
//    change a verdict. The key is the raw key itself, never an address:
//    a rotated key is a different byte string and simply misses.
// ---------------------------------------------------------------------------

const VERIFY_CACHE_CAPACITY: usize = 4096;
const KEY_CACHE_CAPACITY: usize = 4096;

/// (algorithm, public key, signature, message) — each the SHA3-256 of
/// the exact input (hex text for the two hex inputs, raw bytes for the
/// message), so the tuple is strictly bound to one verification query.
type VerifyCacheKey = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

/// A bounded LRU map with O(1) lookup, touch, insert and eviction.
/// Entries live in an arena; the hash map points at arena slots and a
/// doubly linked list through the slots keeps LRU (head) → MRU (tail)
/// order. (Each key is stored twice — once in the map, once in its
/// arena node for eviction — in exchange for O(1) operations; the
/// result-cache key is 128 fixed bytes and the key-cache key is the
/// 1952-byte raw public key.)
struct LruCache<K, V> {
    map: std::collections::HashMap<K, usize>,
    nodes: Vec<LruNode<K, V>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    capacity: usize,
}

struct LruNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

impl<K: Eq + std::hash::Hash + Clone, V> LruCache<K, V> {
    fn new(capacity: usize) -> Self {
        LruCache {
            map: std::collections::HashMap::new(),
            nodes: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            capacity,
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn detach(&mut self, slot: usize) {
        let (prev, next) = (self.nodes[slot].prev, self.nodes[slot].next);
        match prev {
            Some(p) => self.nodes[p].next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].prev = prev,
            None => self.tail = prev,
        }
        self.nodes[slot].prev = None;
        self.nodes[slot].next = None;
    }

    fn attach_tail(&mut self, slot: usize) {
        self.nodes[slot].prev = self.tail;
        self.nodes[slot].next = None;
        match self.tail {
            Some(t) => self.nodes[t].next = Some(slot),
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
    }

    fn touch(&mut self, slot: usize) {
        if self.tail != Some(slot) {
            self.detach(slot);
            self.attach_tail(slot);
        }
    }

    /// Look up `key`; on a hit the entry becomes most-recently-used.
    fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        let slot = *self.map.get(key)?;
        self.touch(slot);
        Some(&self.nodes[slot].value)
    }

    /// Insert or replace; the entry becomes most-recently-used and the
    /// least-recently-used entries are evicted beyond capacity.
    fn insert(&mut self, key: K, value: V) {
        if let Some(&slot) = self.map.get(&key) {
            self.nodes[slot].value = value;
            self.touch(slot);
            return;
        }
        let slot = match self.free_slots.pop() {
            Some(s) => {
                self.nodes[s] = LruNode {
                    key: key.clone(),
                    value,
                    prev: None,
                    next: None,
                };
                s
            }
            None => {
                self.nodes.push(LruNode {
                    key: key.clone(),
                    value,
                    prev: None,
                    next: None,
                });
                self.nodes.len() - 1
            }
        };
        self.map.insert(key, slot);
        self.attach_tail(slot);
        while self.map.len() > self.capacity {
            let head = self.head.expect("over-capacity cache is non-empty");
            self.detach(head);
            self.map.remove(&self.nodes[head].key);
            self.free_slots.push(head);
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free_slots.clear();
        self.head = None;
        self.tail = None;
    }
}

fn verify_cache() -> &'static std::sync::Mutex<LruCache<VerifyCacheKey, ()>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<LruCache<VerifyCacheKey, ()>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(LruCache::new(VERIFY_CACHE_CAPACITY)))
}

fn key_cache(
) -> &'static std::sync::Mutex<LruCache<Vec<u8>, ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<LruCache<Vec<u8>, ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(LruCache::new(KEY_CACHE_CAPACITY)))
}

static RESULT_CACHE_ON: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);
static KEY_CACHE_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Operator/test tool: enable or disable the positive result cache.
/// Does not affect consensus correctness (the cache is positive-only).
pub fn set_result_cache_enabled(enabled: bool) {
    RESULT_CACHE_ON.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Operator/test tool: enable or disable the decoded-key cache (QW1a).
/// Does not affect consensus correctness (decoding is a pure function).
pub fn set_key_cache_enabled(enabled: bool) {
    KEY_CACHE_ON.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

fn verified_before(key: &VerifyCacheKey) -> bool {
    if !RESULT_CACHE_ON.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let mut guard = verify_cache().lock().unwrap();
    guard.get(key).is_some()
}

fn remember_valid(key: VerifyCacheKey) {
    if !RESULT_CACHE_ON.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut guard = verify_cache().lock().unwrap();
    guard.insert(key, ());
}

/// Operator/test tool; does not affect consensus correctness.
pub fn clear_verification_cache() {
    let mut guard = verify_cache().lock().unwrap();
    guard.clear();
    drop(guard);
    let mut guard = key_cache().lock().unwrap();
    guard.clear();
}

/// `fortress.crypto.verify` — hex string inputs, bool output, never raises.
pub fn verify(algorithm: &str, public_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    if message.len() > 2_000_000 {
        return false;
    }
    // The key digests the exact inputs, so it can be built (and the
    // cache consulted) before any hex decoding happens.
    let key: VerifyCacheKey = (
        sha3_256(algorithm.as_bytes()),
        sha3_256(public_hex.as_bytes()),
        sha3_256(signature_hex.as_bytes()),
        sha3_256(message),
    );
    if verified_before(&key) {
        return true;
    }
    let public = match hex::decode(public_hex) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let signature = match hex::decode(signature_hex) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let valid = verify_raw(algorithm, &public, message, &signature);
    if valid {
        remember_valid(key);
    }
    valid
}

fn verify_raw(algorithm: &str, public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match algorithm {
        DEMO => {
            if public.len() != 32 || signature.len() != 64 {
                return false;
            }
            verify_ed25519(public, message, signature)
        }
        PQC => {
            if public.len() > 8192 || signature.len() > 30_000 {
                return false;
            }
            verify_ml_dsa(public, message, signature)
        }
        SLH => {
            if public.len() > 8192 || signature.len() > 30_000 {
                return false;
            }
            verify_slh_dsa(public, message, signature)
        }
        ECDSA => {
            if public.len() != ECDSA_PK_LEN || signature.len() != ECDSA_SIG_LEN {
                return false;
            }
            verify_ecdsa(public, message, signature)
        }
        _ => false,
    }
}

/// ECDSA/secp256k1 verification over SHA-256(message), mirroring the
/// Python `cryptography` ECDSA(SHA256()) path. Only low-s signatures
/// are valid (the malleable high-s twin is rejected), and only the
/// 33-byte compressed SEC1 public key form is accepted.
pub fn verify_ecdsa(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use k256::ecdsa::{Signature, VerifyingKey};
    if public.len() != ECDSA_PK_LEN || !(public[0] == 0x02 || public[0] == 0x03) {
        return false;
    }
    if signature.len() != ECDSA_SIG_LEN {
        return false;
    }
    let s: &[u8; 32] = match signature[32..].try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if *s > SECP256K1_HALF_ORDER {
        return false;
    }
    let vk = match VerifyingKey::from_sec1_bytes(public) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = match Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    // The RustCrypto Verifier hashes the message with SHA-256,
    // matching the Python ECDSA(SHA256()) path.
    use k256::ecdsa::signature::Verifier;
    vk.verify(message, &sig).is_ok()
}

pub fn verify_ed25519(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let vk = match VerifyingKey::from_bytes(public.try_into().unwrap_or(&[0u8; 32])) {
        Ok(v) if public.len() == 32 => v,
        _ => return false,
    };
    let sig = match Signature::from_slice(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify(message, &sig).is_ok()
}

/// QW1a: the decoded ML-DSA verifying key for a raw public key,
/// from the bounded LRU cache when enabled. `VerifyingKey::decode`
/// (ExpandA) is a pure function of the raw key bytes; on a miss the
/// decode runs outside the cache lock and the result is inserted
/// afterwards (double-checked, so a racing insert wins and no entry
/// is ever replaced by an unequal value — values for one key are
/// identical by construction).
fn decoded_verifying_key(raw: &[u8]) -> Option<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>> {
    use ml_dsa::{MlDsa65, VerifyingKey};
    if KEY_CACHE_ON.load(std::sync::atomic::Ordering::Relaxed) {
        let mut guard = key_cache().lock().unwrap();
        if let Some(vk) = guard.get(raw).cloned() {
            return Some(vk);
        }
    }
    let raw_arr: &[u8; ML_DSA_PK_LEN] = raw.try_into().ok()?;
    let vk = VerifyingKey::<MlDsa65>::decode(raw_arr.into());
    if KEY_CACHE_ON.load(std::sync::atomic::Ordering::Relaxed) {
        let mut guard = key_cache().lock().unwrap();
        if guard.get(raw).is_none() {
            guard.insert(raw.to_vec(), vk.clone());
        }
    }
    Some(vk)
}

pub fn verify_ml_dsa(public_pem: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{MlDsa65, Signature, Verifier};
    if signature.len() != ML_DSA_SIG_LEN {
        return false;
    }
    let raw = match spki_raw(PQC, public_pem) {
        Some(r) => r,
        None => return false,
    };
    let vk = match decoded_verifying_key(&raw) {
        Some(v) => v,
        None => return false,
    };
    let sig = match Signature::<MlDsa65>::try_from(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify(message, &sig).is_ok()
}

pub fn verify_slh_dsa(public_pem: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use slh_dsa::signature::Verifier;
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    if signature.is_empty() || signature.len() > 7856 {
        return false;
    }
    let raw = match spki_raw(SLH, public_pem) {
        Some(r) => r,
        None => return false,
    };
    let vk = match VerifyingKey::<Sha2_128s>::try_from(raw.as_slice()) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = match Signature::<Sha2_128s>::try_from(signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify(message, &sig).is_ok()
}

/// The 33-byte compressed SEC1 public key for a 32-byte ECDSA secret
/// scalar, or None when the scalar is not a valid secp256k1 secret
/// (zero or >= the group order). Mirrors the Python wallet's
/// public-key derivation (`cryptography` SECP256K1 compressed point).
pub fn ecdsa_public_key(private: &[u8]) -> Option<Vec<u8>> {
    use k256::ecdsa::SigningKey;
    if private.len() != ECDSA_SK_LEN {
        return None;
    }
    let key = SigningKey::from_slice(private).ok()?;
    Some(key.verifying_key().to_encoded_point(true).as_bytes().to_vec())
}

/// `fortress.crypto.sign`. Returns the signature hex.
/// ML-DSA signing mirrors pq_lib: the seed is extracted from the PKCS#8
/// "both" form when present; the expanded-key-only form uses the crate's
/// expanded-key constructor. SLH-DSA signing (added after stage 1, see
/// the design-doc addendum in section 10) mirrors pq_lib's raw-secret-key
/// extraction (`_slh_raw_sk`): the OpenSSL 3.5 form holds the full
/// 64-byte FIPS 205 secret key as the PKCS#8 private octets; the legacy
/// seed-only form (an inner OCTET STRING of SK.seed || SK.prf) is
/// completed with the public key embedded in the PKCS#8 [1] field,
/// exactly as pq_lib.sign does when no public key is passed separately.
/// The crate's `Signer` produces the FIPS 205 deterministic variant
/// (opt_rand = PK.seed); Python's pqcrypto engine produces the
/// randomised variant. Both verify under either implementation.
pub fn sign(algorithm: &str, private_hex: &str, message: &[u8]) -> Result<String, Reject> {
    let private = hex::decode(private_hex).map_err(|_| Reject::new("invalid private key"))?;
    match algorithm {
        DEMO => {
            use ed25519_dalek::{Signer, SigningKey};
            if private.len() != 32 {
                return Err(Reject::new("invalid Ed25519 private key"));
            }
            let seed: [u8; 32] = private.as_slice().try_into().unwrap();
            let key = SigningKey::from_bytes(&seed);
            Ok(hex::encode(key.sign(message).to_bytes()))
        }
        PQC => Ok(hex::encode(ml_dsa_sign(&private, message)?)),
        SLH => Ok(hex::encode(slh_dsa_sign(&private, message)?)),
        ECDSA => {
            use k256::ecdsa::{Signature, SigningKey};
            if private.len() != ECDSA_SK_LEN {
                return Err(Reject::new("invalid ECDSA private key"));
            }
            let key = SigningKey::from_slice(&private)
                .map_err(|_| Reject::new("invalid ECDSA private key"))?;
            // The RustCrypto Signer hashes with SHA-256 (matching the
            // Python ECDSA(SHA256()) path), signs deterministically
            // (RFC 6979) and returns the low-s normalised form.
            use k256::ecdsa::signature::Signer;
            let sig: Signature = key.sign(message);
            Ok(hex::encode(sig.to_bytes()))
        }
        _ => Err(Reject::new("unsupported signature algorithm for Rust signing")),
    }
}

/// Extract the PKCS#8 private octets, mirroring pq_lib._parse_pkcs8
/// (outer SEQUENCE consuming the whole DER, version 0/1, the
/// AlgorithmIdentifier SEQUENCE content equal to the algorithm OID
/// TLV, then the privateKey OCTET STRING).
fn pkcs8_octets(private_pem: &[u8], oid_tlv: &[u8]) -> Option<Vec<u8>> {
    let der = pem_decode(private_pem, "PRIVATE KEY")?;
    let (tag, outer, end) = read_tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    let (tag, version, pos) = read_tlv(outer, 0)?;
    if tag != 0x02 || (version != [0] && version != [1]) {
        return None;
    }
    let (tag, alg, pos) = read_tlv(outer, pos)?;
    if tag != 0x30 || alg != oid_tlv {
        return None;
    }
    let (tag, octets, _pos) = read_tlv(outer, pos)?;
    if tag != 0x04 {
        return None;
    }
    Some(octets.to_vec())
}

/// Mirror of pq_lib.embedded_public_raw: the raw public key from the
/// PKCS#8 v2 [1] field (a BIT STRING wrapping), if present and
/// well-formed. Python raises on a malformed [1]; callers here treat
/// that as "no usable embedded key", which fails the sign either way.
fn embedded_public_raw(private_pem: &[u8]) -> Option<Vec<u8>> {
    let der = pem_decode(private_pem, "PRIVATE KEY")?;
    let (tag, outer, end) = read_tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    let (_, _, pos) = read_tlv(outer, 0)?;
    let (_, _, pos) = read_tlv(outer, pos)?;
    let (_, _, mut pos) = read_tlv(outer, pos)?;
    while pos < outer.len() {
        let (tag, value, next) = read_tlv(outer, pos)?;
        pos = next;
        if tag == 0xA1 {
            let (inner_tag, bits, inner_end) = read_tlv(value, 0)?;
            if inner_tag != 0x03 || inner_end != value.len() || bits.is_empty() || bits[0] != 0 {
                return None;
            }
            return Some(bits[1..].to_vec());
        }
    }
    None
}

fn slh_dsa_sign(private_pem: &[u8], message: &[u8]) -> Result<Vec<u8>, Reject> {
    use slh_dsa::signature::Signer;
    use slh_dsa::{Sha2_128s, SigningKey};
    let octets = pkcs8_octets(private_pem, SLH_DSA_OID)
        .ok_or_else(|| Reject::new("invalid SLH-DSA private key"))?;
    let raw_sk: Vec<u8> = if octets.len() == SLH_SK_LEN {
        // OpenSSL 3.5 form: the full FIPS 205 secret key, self-contained.
        octets
    } else {
        // Legacy seed-only form: inner OCTET STRING of SK.seed || SK.prf
        // (32 bytes); the public half (PK.seed || PK.root) completes it.
        let (tag, seed_prf, end) = read_tlv(&octets, 0)
            .ok_or_else(|| Reject::new("invalid SLH-DSA private key encoding"))?;
        if tag != 0x04 || end != octets.len() || seed_prf.len() != 32 {
            return Err(Reject::new("invalid SLH-DSA private key encoding"));
        }
        let seed_prf = seed_prf.to_vec();
        let raw_public = embedded_public_raw(private_pem)
            .filter(|pk| pk.len() == SLH_PK_LEN)
            .ok_or_else(|| {
                Reject::new("SLH-DSA signing requires the matching public key")
            })?;
        let mut raw = seed_prf.to_vec();
        raw.extend_from_slice(&raw_public);
        raw
    };
    let key = SigningKey::<Sha2_128s>::try_from(raw_sk.as_slice())
        .map_err(|_| Reject::new("invalid SLH-DSA private key"))?;
    let signature = key.sign(message);
    Ok(signature.to_bytes().as_slice().to_vec())
}

fn ml_dsa_sign(private_pem: &[u8], message: &[u8]) -> Result<Vec<u8>, Reject> {
    use ml_dsa::{MlDsa65, Signer, SigningKey, SignatureEncoding};
    let (seed, expanded) = ml_dsa_private_parts(private_pem)
        .ok_or_else(|| Reject::new("invalid ML-DSA private key"))?;
    if let Some(seed) = seed {
        let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
        return Ok(sk.sign(message).to_bytes().to_vec());
    }
    let expanded = expanded.ok_or_else(|| Reject::new("invalid ML-DSA private key"))?;
    #[allow(deprecated)]
    let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(
        expanded
            .as_slice()
            .try_into()
            .map_err(|_| Reject::new("invalid ML-DSA expanded key"))?,
    );
    Ok(sk.sign(message).to_bytes().to_vec())
}

/// Parse the PKCS#8 private octets of an ML-DSA-65 key and return
/// (seed, expanded_sk), mirroring pq_lib._parse_pkcs8 +
/// _ml_dsa_private_octets_to_seed_and_sk. The first octet of the private
/// octets selects the CHOICE form: 0x80 = [0] seed, 0x04 = expandedKey
/// OCTET STRING, 0x30 = SEQUENCE { seed OCTET STRING, expanded OCTET
/// STRING } ("both" form produced by pq_lib.keygen / OpenSSL 3.5).
fn ml_dsa_private_parts(private_pem: &[u8]) -> Option<(Option<[u8; 32]>, Option<Vec<u8>>)> {
    let der = pem_decode(private_pem, "PRIVATE KEY")?;
    let (tag, outer, end) = read_tlv(&der, 0)?;
    if tag != 0x30 || end != der.len() {
        return None;
    }
    let (tag, version, pos) = read_tlv(outer, 0)?;
    if tag != 0x02 || (version != [0] && version != [1]) {
        return None;
    }
    if !alg_content_matches(&outer[pos..], ML_DSA_65_OID) {
        return None;
    }
    let (_, _, pos) = read_tlv(outer, pos)?;
    let (tag, octets, _pos) = read_tlv(outer, pos)?;
    if tag != 0x04 || octets.is_empty() {
        return None;
    }
    match octets[0] {
        0x80 => {
            let (tag, seed, end) = read_tlv(octets, 0)?;
            if tag != 0x80 || end != octets.len() || seed.len() != 32 {
                return None;
            }
            let mut s = [0u8; 32];
            s.copy_from_slice(seed);
            Some((Some(s), None))
        }
        0x04 => {
            let (tag, sk, end) = read_tlv(octets, 0)?;
            if tag != 0x04 || end != octets.len() || sk.len() != 4032 {
                return None;
            }
            Some((None, Some(sk.to_vec())))
        }
        0x30 => {
            let (tag, body, end) = read_tlv(octets, 0)?;
            if tag != 0x30 || end != octets.len() {
                return None;
            }
            let (t1, seed, p1) = read_tlv(body, 0)?;
            let (t2, sk, p2) = read_tlv(body, p1)?;
            if t1 != 0x04 || t2 != 0x04 || p2 != body.len() || seed.len() != 32 || sk.len() != 4032 {
                return None;
            }
            let mut s = [0u8; 32];
            s.copy_from_slice(seed);
            Some((Some(s), Some(sk.to_vec())))
        }
        _ => None,
    }
}

#[cfg(test)]
mod lru_tests {
    use super::LruCache;

    #[test]
    fn lru_evicts_least_recently_used() {
        let mut c: LruCache<String, u32> = LruCache::new(3);
        c.insert("a".to_string(), 1);
        c.insert("b".to_string(), 2);
        c.insert("c".to_string(), 3);
        // Touch "a" so "b" becomes the LRU entry.
        assert_eq!(c.get("a"), Some(&1));
        c.insert("d".to_string(), 4);
        assert_eq!(c.len(), 3);
        assert_eq!(c.get("b"), None);
        assert_eq!(c.get("a"), Some(&1));
        assert_eq!(c.get("c"), Some(&3));
        assert_eq!(c.get("d"), Some(&4));
    }

    #[test]
    fn lru_capacity_is_bounded_under_churn() {
        let mut c: LruCache<u64, u64> = LruCache::new(16);
        for i in 0..10_000u64 {
            c.insert(i, i * 2);
            assert!(c.len() <= 16);
        }
        // The most recent 16 keys survive.
        for i in (10_000 - 16)..10_000u64 {
            assert_eq!(c.get(&i), Some(&(i * 2)));
        }
        assert_eq!(c.get(&0), None);
    }

    #[test]
    fn lru_insert_replaces_and_touches() {
        let mut c: LruCache<String, u32> = LruCache::new(2);
        c.insert("a".to_string(), 1);
        c.insert("b".to_string(), 2);
        c.insert("a".to_string(), 10);
        c.insert("c".to_string(), 3);
        assert_eq!(c.get("a"), Some(&10));
        assert_eq!(c.get("b"), None);
        assert_eq!(c.get("c"), Some(&3));
    }

    #[test]
    fn lru_clear_empties() {
        let mut c: LruCache<u64, u64> = LruCache::new(4);
        c.insert(1, 1);
        c.insert(2, 2);
        c.clear();
        assert_eq!(c.len(), 0);
        assert_eq!(c.get(&1), None);
        c.insert(3, 3);
        assert_eq!(c.get(&3), Some(&3));
    }

    #[test]
    fn lru_free_slots_are_reused() {
        let mut c: LruCache<u64, u64> = LruCache::new(2);
        for i in 0..1_000u64 {
            c.insert(i, i);
        }
        // Arena must not grow without bound under eviction churn.
        assert!(c.nodes.len() <= 3, "arena grew to {}", c.nodes.len());
    }
}
