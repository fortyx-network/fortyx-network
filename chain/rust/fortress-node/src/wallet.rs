//! Wallet records ({algorithm, public_key, private_key, address}) —
//! loading plaintext devnet wallets and generating new ones, byte
//! compatible with `fortress.crypto.new_wallet` / `fortress.vault`:
//!
//! - ed25519-demo: raw 32-byte keys, hex encoded;
//! - ECDSA-secp256k1: 32-byte scalar private key / 33-byte compressed
//!   SEC1 public key, hex encoded (NOT post-quantum);
//! - ML-DSA-65: PEM text (SPKI public / PKCS#8 private), hex encoded.
//!   Generation uses the PKCS#8 seed-only form ([0] seed), which both
//!   Python engines (pq_lib and the OpenSSL EVP bridge) and OpenSSL 3.5
//!   accept; fortress-core's signer extracts the seed from it.
//!
//! Vault-encrypted wallets (`fortress.vault.lock` format,
//! `fortress-scrypt-aes256gcm-v1`) are unlocked in [`load_wallet`],
//! mirroring `fortress.vault.load_signer`: the passphrase comes from
//! the `FORTYX_VALIDATOR_PASSPHRASE` environment variable when set,
//! otherwise from a non-echoing terminal prompt with Python's exact
//! prompt text; with neither available the load fails closed. The
//! passphrase and the derived key are zeroized after use, decrypted
//! keys live in memory only, and nothing secret is logged.

use crate::sjson;
use fortress_core::crypto;
use fortress_core::json::Json;
use fortress_core::Reject;
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroizing;

/// Environment variable consulted for the vault passphrase before
/// falling back to the interactive prompt (automation/devnets; the
/// prompt is the safer default and the one Python uses).
pub const PASSPHRASE_ENV: &str = "FORTYX_VALIDATOR_PASSPHRASE";

/// `fortress.vault.load_signer`: plaintext records load as before;
/// vault-encrypted records are unlocked with a passphrase obtained
/// out-of-band (env var or prompt — never a command-line argument).
pub fn load_wallet(path: &Path) -> Result<Json, Reject> {
    let data = sjson::load_file(path)?;
    if data.get("vault").is_some() {
        let passphrase = acquire_passphrase(path)?;
        return unlock_wallet(&data, &passphrase).map_err(|exc| {
            Reject::new(format!("wallet {}: {}", path.display(), exc.0))
        });
    }
    check_plaintext_wallet(&data, path)?;
    Ok(data)
}

fn check_plaintext_wallet(data: &Json, path: &Path) -> Result<(), Reject> {
    for key in ["algorithm", "public_key", "private_key", "address"] {
        if data.get(key).and_then(|v| v.as_str()).is_none() {
            return Err(Reject::new(format!(
                "wallet {} is missing {key}",
                path.display()
            )));
        }
    }
    Ok(())
}

fn acquire_passphrase(path: &Path) -> Result<Zeroizing<String>, Reject> {
    if let Ok(passphrase) = std::env::var(PASSPHRASE_ENV) {
        return Ok(Zeroizing::new(passphrase));
    }
    // Mirror Python's getpass prompt text exactly. rpassword reads
    // from the terminal without echo; when no terminal is available
    // it errors and we fail closed rather than reading a passphrase
    // from a pipe or a file.
    match rpassword::prompt_password(format!("Enter passphrase for {}: ", path.display())) {
        Ok(passphrase) => Ok(Zeroizing::new(passphrase)),
        Err(_) => Err(Reject::new(format!(
            "wallet {} is vault-encrypted; set {PASSPHRASE_ENV} or run from a terminal to unlock it",
            path.display()
        ))),
    }
}

// -- Vault unlock (fortress/vault.py, format fortress-scrypt-aes256gcm-v1)

const VAULT_FORMAT: &str = "fortress-scrypt-aes256gcm-v1";
const VAULT_AAD: &[u8] = b"FORTRESS-DEVNET/WALLET-VAULT/V1";
const KEYPAIR_CHALLENGE: &[u8] = b"FORTRESS/DEVNET/VAULT/KEYPAIR-CHECK/V1\0";

fn exact_keys(value: &Json, expected: &[&str]) -> bool {
    let mut keys = value.keys().unwrap_or_default();
    keys.sort();
    let mut expected: Vec<&str> = expected.to_vec();
    expected.sort();
    keys.iter().map(|k| k.as_str()).collect::<Vec<_>>() == expected
}

fn get_hex(value: &Json, key: &str) -> Result<Vec<u8>, Reject> {
    let text = value
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| Reject::new("invalid encrypted wallet"))?;
    hex::decode(text).map_err(|_| Reject::new("invalid encrypted wallet"))
}

/// `fortress.vault.unlock`, check for check: exact key sets, format
/// id, salt/nonce/ciphertext bounds, scrypt(N=2^15, r=8, p=1, 32-byte
/// key) + AES-256-GCM with the FORTRESS-DEVNET AAD, decrypted-identity
/// match, then the keypair self-check (address derivation + sign /
/// verify of the vault challenge). Wrong passphrases and tampering
/// fail closed with Python's error wording.
pub fn unlock_wallet(blob: &Json, passphrase: &str) -> Result<Json, Reject> {
    if !exact_keys(blob, &["algorithm", "public_key", "address", "vault"]) {
        return Err(Reject::new("invalid encrypted wallet"));
    }
    let vault = blob.get("vault").cloned().unwrap_or(Json::Null);
    if !exact_keys(&vault, &["format", "salt", "nonce", "ciphertext"])
        || vault.get("format").and_then(|v| v.as_str()) != Some(VAULT_FORMAT)
    {
        return Err(Reject::new("unknown vault format"));
    }
    let salt = get_hex(&vault, "salt")?;
    let nonce = get_hex(&vault, "nonce")?;
    let ciphertext = get_hex(&vault, "ciphertext")?;
    if salt.len() != 16 || nonce.len() != 12 || ciphertext.len() <= 16 || ciphertext.len() >= 100_000
    {
        return Err(Reject::new("invalid vault parameters"));
    }
    if passphrase.is_empty() || passphrase.len() < 12 {
        return Err(Reject::new("password must have 12 or more UTF-8 bytes"));
    }
    let params = scrypt::Params::new(15, 8, 1, 32)
        .map_err(|_| Reject::new("invalid vault parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(passphrase.as_bytes(), &salt, &params, key.as_mut())
        .map_err(|_| Reject::new("invalid vault parameters"))?;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Key, Nonce};
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_ref()));
    let clear = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &ciphertext, aad: VAULT_AAD },
        )
        .map_err(|_| Reject::new("wrong passphrase or tampered wallet"))?;
    let clear = Zeroizing::new(clear);
    let wallet = sjson::parse_strict(&clear, sjson::Limits::file())
        .map_err(|_| Reject::new("invalid decrypted wallet"))?;
    if !exact_keys(&wallet, &["algorithm", "public_key", "private_key", "address"]) {
        return Err(Reject::new("invalid decrypted wallet"));
    }
    for key in ["algorithm", "public_key", "private_key", "address"] {
        if wallet.get(key).and_then(|v| v.as_str()).is_none() {
            return Err(Reject::new("invalid decrypted wallet"));
        }
    }
    for key in ["algorithm", "public_key", "address"] {
        if wallet.get(key) != blob.get(key) {
            return Err(Reject::new("vault identity mismatch"));
        }
    }
    assert_keypair(&wallet)?;
    Ok(wallet)
}

/// `fortress.vault._assert_keypair`: the stored address must be the
/// address derived from (algorithm, public_key), and the private key
/// must sign the vault challenge verifiably. SLH-DSA has no Rust
/// signer (fortress-core is verify-only for SLH, stage-1 scope), so
/// for SLH wallets the sign half cannot be performed in Rust; the
/// address half still runs. That matches the pre-existing behaviour
/// of a plaintext SLH wallet under fortress-node, whose key loads but
/// cannot sign votes either.
fn assert_keypair(wallet: &Json) -> Result<(), Reject> {
    let algorithm = wallet.get("algorithm").and_then(|v| v.as_str()).unwrap_or("");
    let public_key = wallet.get("public_key").and_then(|v| v.as_str()).unwrap_or("");
    let private_key = wallet.get("private_key").and_then(|v| v.as_str()).unwrap_or("");
    let address = wallet.get("address").and_then(|v| v.as_str()).unwrap_or("");
    let derived = crypto::address(algorithm, public_key)
        .map_err(|_| Reject::new("wallet identity mismatch"))?;
    if derived != address {
        return Err(Reject::new("wallet identity mismatch"));
    }
    match crypto::sign(algorithm, private_key, KEYPAIR_CHALLENGE) {
        Ok(signature) => {
            if !crypto::verify(algorithm, public_key, KEYPAIR_CHALLENGE, &signature) {
                return Err(Reject::new("private key does not match wallet identity"));
            }
        }
        Err(_) if algorithm == crypto::SLH => {}
        Err(_) => return Err(Reject::new("wallet signing key invalid")),
    }
    Ok(())
}

fn wallet_json(algorithm: &str, public_key: String, private_key: String) -> Result<Json, Reject> {
    let address = crypto::address(algorithm, &public_key)?;
    let mut out = BTreeMap::new();
    out.insert("algorithm".into(), Json::Str(algorithm.to_string()));
    out.insert("public_key".into(), Json::Str(public_key));
    out.insert("private_key".into(), Json::Str(private_key));
    out.insert("address".into(), Json::Str(address));
    Ok(Json::Object(out))
}

pub fn new_wallet(algorithm: &str) -> Result<Json, Reject> {
    match algorithm {
        crypto::DEMO => {
            use ed25519_dalek::SigningKey;
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            let public = hex::encode(key.verifying_key().to_bytes());
            let private = hex::encode(key.to_bytes());
            wallet_json(algorithm, public, private)
        }
        crypto::PQC => {
            let (public_pem, private_pem) = ml_dsa_keypair()?;
            wallet_json(
                algorithm,
                hex::encode(public_pem.as_bytes()),
                hex::encode(private_pem.as_bytes()),
            )
        }
        crypto::ECDSA => {
            // Random 32-byte scalar; the retry covers the negligible
            // chance of drawing an invalid scalar (zero / >= order).
            let mut scalar = [0u8; 32];
            let public = loop {
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut scalar);
                if let Some(pk) = crypto::ecdsa_public_key(&scalar) {
                    break pk;
                }
            };
            wallet_json(algorithm, hex::encode(public), hex::encode(scalar))
        }
        _ => Err(Reject::new(format!(
            "fortress-node cannot generate {algorithm} wallets (Python tooling remains the signer)"
        ))),
    }
}

// -- ML-DSA-65 key material in the Python/OpenSSL PEM/DER formats ---------

const ML_DSA_65_OID_TLV: &[u8] = &[
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

fn ml_dsa_keypair() -> Result<(String, String), Reject> {
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let vk = sk.verifying_key();
    let raw_pk = vk.encode();
    // SPKI: SEQUENCE { SEQUENCE { OID }, BIT STRING 0x00 || raw }
    let alg = der_tlv(0x30, ML_DSA_65_OID_TLV);
    let mut bit_content = vec![0u8];
    bit_content.extend_from_slice(raw_pk.as_ref() as &[u8]);
    let bits = der_tlv(0x03, &bit_content);
    let mut spki_body = alg.clone();
    spki_body.extend_from_slice(&bits);
    let spki = der_tlv(0x30, &spki_body);
    // PKCS#8 seed form: SEQUENCE { INTEGER 0, alg, OCTET STRING { [0] seed } }
    let version = der_tlv(0x02, &[0]);
    let mut seed_form = vec![0x80, 0x20];
    seed_form.extend_from_slice(&seed);
    let octets = der_tlv(0x04, &seed_form);
    let mut pkcs8_body = version;
    pkcs8_body.extend_from_slice(&alg);
    pkcs8_body.extend_from_slice(&octets);
    let pkcs8 = der_tlv(0x30, &pkcs8_body);
    // Sanity: the generated pair must sign/verify through fortress-core,
    // i.e. through exactly the parsers the Python side cross-checks.
    let public_hex = hex::encode(pem_encode("PUBLIC KEY", &spki).as_bytes());
    let private_hex = hex::encode(pem_encode("PRIVATE KEY", &pkcs8).as_bytes());
    let sig = crypto::sign(crypto::PQC, &private_hex, b"fortress-node keygen check")
        .map_err(|e| Reject::new(format!("generated ML-DSA key cannot sign: {}", e.0)))?;
    if !crypto::verify(crypto::PQC, &public_hex, b"fortress-node keygen check", &sig) {
        return Err(Reject::new("generated ML-DSA key failed self-verification"));
    }
    Ok((pem_encode("PUBLIC KEY", &spki), pem_encode("PRIVATE KEY", &pkcs8)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PASSPHRASE: &str = "throwaway-test-passphrase";

    /// Independent construction of a `fortress.vault.lock` blob from
    /// the documented format (fixed salt/nonce; throwaway keys only),
    /// so the unlock tests do not just mirror the production code.
    fn lock_for_test(wallet: &Json, passphrase: &str) -> Json {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Key, Nonce};
        let salt = [7u8; 16];
        let nonce = [9u8; 12];
        let params = scrypt::Params::new(15, 8, 1, 32).unwrap();
        let mut key = [0u8; 32];
        scrypt::scrypt(passphrase.as_bytes(), &salt, &params, &mut key).unwrap();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: wallet.canonical().as_slice(), aad: VAULT_AAD },
            )
            .unwrap();
        let mut vault = BTreeMap::new();
        vault.insert("format".into(), Json::Str(VAULT_FORMAT.to_string()));
        vault.insert("salt".into(), Json::Str(hex::encode(salt)));
        vault.insert("nonce".into(), Json::Str(hex::encode(nonce)));
        vault.insert("ciphertext".into(), Json::Str(hex::encode(ciphertext)));
        let mut blob = BTreeMap::new();
        for key in ["algorithm", "public_key", "address"] {
            blob.insert(key.into(), wallet.get(key).cloned().unwrap_or(Json::Null));
        }
        blob.insert("vault".into(), Json::Object(vault));
        Json::Object(blob)
    }

    fn assert_roundtrip(algorithm: &str) {
        let wallet = new_wallet(algorithm).unwrap();
        let blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        let unlocked = unlock_wallet(&blob, TEST_PASSPHRASE).unwrap();
        for key in ["algorithm", "public_key", "private_key", "address"] {
            assert_eq!(unlocked.get(key), wallet.get(key), "field {key}");
        }
    }

    #[test]
    fn vault_unlock_roundtrip_ed25519() {
        assert_roundtrip(crypto::DEMO);
    }

    #[test]
    fn vault_unlock_roundtrip_ml_dsa() {
        assert_roundtrip(crypto::PQC);
    }

    #[test]
    fn vault_unlock_roundtrip_ecdsa() {
        assert_roundtrip(crypto::ECDSA);
    }

    #[test]
    fn vault_unlock_wrong_passphrase_fails_closed() {
        let wallet = new_wallet(crypto::DEMO).unwrap();
        let blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        let err = unlock_wallet(&blob, "a-different-passphrase").unwrap_err();
        assert!(err.0.contains("wrong passphrase or tampered wallet"), "{}", err.0);
    }

    #[test]
    fn vault_unlock_short_passphrase_rejected() {
        let wallet = new_wallet(crypto::DEMO).unwrap();
        let blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        let err = unlock_wallet(&blob, "short").unwrap_err();
        assert!(err.0.contains("12 or more UTF-8 bytes"), "{}", err.0);
    }

    #[test]
    fn vault_unlock_tampered_ciphertext_fails_closed() {
        let wallet = new_wallet(crypto::DEMO).unwrap();
        let mut blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        let mut vault = blob.get("vault").unwrap().as_map().unwrap().clone();
        let mut ct = vault.get("ciphertext").unwrap().as_str().unwrap().to_string();
        ct.replace_range(0..2, if ct.starts_with("00") { "ff" } else { "00" });
        vault.insert("ciphertext".into(), Json::Str(ct));
        blob.as_map_mut().unwrap().insert("vault".into(), Json::Object(vault));
        let err = unlock_wallet(&blob, TEST_PASSPHRASE).unwrap_err();
        assert!(err.0.contains("wrong passphrase or tampered wallet"), "{}", err.0);
    }

    #[test]
    fn vault_unlock_identity_mismatch_rejected() {
        let wallet = new_wallet(crypto::DEMO).unwrap();
        let mut blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        blob.as_map_mut()
            .unwrap()
            .insert("address".into(), Json::Str("fort1".to_string() + &"0".repeat(40)));
        let err = unlock_wallet(&blob, TEST_PASSPHRASE).unwrap_err();
        assert!(err.0.contains("vault identity mismatch"), "{}", err.0);
    }

    #[test]
    fn load_wallet_plaintext_unchanged_and_vault_via_env() {
        let dir = std::env::temp_dir().join(format!("fortress-node-wallet-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wallet = new_wallet(crypto::DEMO).unwrap();
        let plain_path = dir.join("plain.json");
        sjson::save_file(&plain_path, &wallet, true).unwrap();
        let loaded = load_wallet(&plain_path).unwrap();
        assert_eq!(loaded.get("address"), wallet.get("address"));

        let blob = lock_for_test(&wallet, TEST_PASSPHRASE);
        let vault_path = dir.join("vault.json");
        sjson::save_file(&vault_path, &blob, true).unwrap();
        std::env::set_var(PASSPHRASE_ENV, TEST_PASSPHRASE);
        let unlocked = load_wallet(&vault_path).unwrap();
        assert_eq!(unlocked.get("private_key"), wallet.get("private_key"));
        std::env::set_var(PASSPHRASE_ENV, "a-different-passphrase");
        let err = load_wallet(&vault_path).unwrap_err();
        assert!(err.0.contains("wrong passphrase or tampered wallet"), "{}", err.0);
        std::env::remove_var(PASSPHRASE_ENV);
        std::fs::remove_dir_all(&dir).ok();
    }
}
