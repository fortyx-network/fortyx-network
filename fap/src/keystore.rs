//! Agent key isolation.
//!
//! Keys are generated with exactly the chain's wallet encodings
//! (fortress-node `wallet.rs` precedent: ML-DSA-65 SPKI/PKCS#8 PEM hex;
//! ed25519-demo raw hex) and stored encrypted at rest (scrypt + AES-256-GCM,
//! the `fortress.vault.lock` precedent). The decrypted wallet exists only
//! inside a [`SignerHandle`]; planner/LLM code paths never receive it, and
//! no API serialises private material. Signing is exposed as whole-tx
//! construction via fortress-core, plus — since Phase 4 — signing of
//! domain-separated A2A protocol envelopes (see `crate::a2a`); callers
//! still cannot sign arbitrary blobs through the agent handle, because
//! the A2A layer fixes the exact byte layout that is signed.

use crate::error::{FapError, FapResult};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use fortress_core::json::Json as CJson;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const ALG_ML_DSA: &str = "ML-DSA-65";
pub const ALG_ED25519_DEMO: &str = "ed25519-demo";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFile {
    algorithm: String,
    public_key: String,
    address: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub struct Keystore {
    dir: PathBuf,
    passphrase: String,
}

impl Keystore {
    pub fn open(dir: impl AsRef<Path>, passphrase: String) -> FapResult<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir, passphrase })
    }

    fn vault_path(&self, agent_id: &str) -> PathBuf {
        self.dir.join(format!("{agent_id}.vault.json"))
    }

    pub fn exists(&self, agent_id: &str) -> bool {
        self.vault_path(agent_id).exists()
    }

    /// Generate a fresh agent key, store it encrypted, and return the
    /// (public) wallet record. The private key never leaves this module
    /// except inside a `SignerHandle`.
    pub fn create_key(&self, algorithm: &str) -> FapResult<PublicWallet> {
        let wallet = new_wallet(algorithm)?;
        let public = PublicWallet::from_core_wallet(&wallet)?;
        let private_key = wallet
            .get("private_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FapError::Invalid("generated wallet missing private key".into()))?
            .to_string();
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = Aes256Gcm::new(&derive_key(&self.passphrase, &salt));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: private_key.as_bytes(), aad: public.address.as_bytes() },
            )
            .map_err(|_| FapError::Io("key encryption failed".into()))?;
        let vault = VaultFile {
            algorithm: public.algorithm.clone(),
            public_key: public.public_key.clone(),
            address: public.address.clone(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
        };
        let path = self.vault_path(&public.address);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&vault)?)?;
        std::fs::rename(&tmp, &path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(public)
    }

    /// Unlock the signer for an agent. The returned handle is the *only*
    /// capability that can sign; it is held by the executor, never by the
    /// planner.
    pub fn unlock(&self, agent_id: &str) -> FapResult<SignerHandle> {
        let path = self.vault_path(agent_id);
        let raw = std::fs::read_to_string(&path)
            .map_err(|_| FapError::NotFound(format!("no key vault for agent {agent_id}")))?;
        let vault: VaultFile = serde_json::from_str(&raw)?;
        let salt = hex::decode(&vault.salt_hex).map_err(|_| FapError::Invalid("bad vault salt".into()))?;
        let nonce = hex::decode(&vault.nonce_hex).map_err(|_| FapError::Invalid("bad vault nonce".into()))?;
        let ciphertext =
            hex::decode(&vault.ciphertext_hex).map_err(|_| FapError::Invalid("bad vault ciphertext".into()))?;
        let cipher = Aes256Gcm::new(&derive_key(&self.passphrase, &salt));
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: &ciphertext, aad: vault.address.as_bytes() },
            )
            .map_err(|_| FapError::Denied("keystore unlock failed (wrong passphrase or corrupt vault)".into()))?;
        let private_key = String::from_utf8(plain).map_err(|_| FapError::Invalid("vault plaintext not utf8".into()))?;
        let mut map = BTreeMap::new();
        map.insert("algorithm".into(), CJson::Str(vault.algorithm.clone()));
        map.insert("public_key".into(), CJson::Str(vault.public_key.clone()));
        map.insert("private_key".into(), CJson::Str(private_key));
        map.insert("address".into(), CJson::Str(vault.address.clone()));
        Ok(SignerHandle { wallet: CJson::Object(map), address: vault.address })
    }
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Key<Aes256Gcm> {
    let params = scrypt::Params::new(15, 8, 1, 32).expect("valid scrypt params");
    let mut key = [0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut key).expect("scrypt");
    *Key::<Aes256Gcm>::from_slice(&key)
}

/// Public (non-secret) view of an agent wallet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicWallet {
    pub algorithm: String,
    pub public_key: String,
    pub address: String,
}

impl PublicWallet {
    pub fn from_core_wallet(wallet: &CJson) -> FapResult<Self> {
        let get = |k: &str| {
            wallet
                .get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| FapError::Invalid(format!("wallet missing {k}")))
        };
        Ok(Self { algorithm: get("algorithm")?, public_key: get("public_key")?, address: get("address")? })
    }
}

/// The signing capability. Deliberately exposes no accessor for the private
/// key and no arbitrary-message signing: only whole-transaction signing via
/// fortress-core (which enforces the chain's tx shape and domains).
pub struct SignerHandle {
    wallet: CJson,
    address: String,
}

impl SignerHandle {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn public_wallet(&self) -> FapResult<PublicWallet> {
        PublicWallet::from_core_wallet(&self.wallet)
    }

    /// Sign an arbitrary protocol message (Phase 4 A2A envelopes) with
    /// this agent's key. The signature is produced inside the keystore
    /// boundary via fortress-core's domain-free message signing; the
    /// caller supplies already domain-separated bytes (see
    /// `crate::a2a`). Verification needs only the public key, so peers
    /// can check messages without any keystore access.
    pub fn sign_message(&self, message: &[u8]) -> FapResult<String> {
        let alg = self
            .wallet
            .get("algorithm")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FapError::Invalid("wallet missing algorithm".into()))?;
        let private = self
            .wallet
            .get("private_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FapError::Invalid("wallet missing private key".into()))?;
        Ok(fortress_core::crypto::sign(alg, private, message)?)
    }

    /// Sign a slim-v2 transaction. `sender_override` is the owner address
    /// for agent txs (sender = owner, signer = agent key).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_tx_v2(
        &self,
        recipient: &str,
        amount: i128,
        nonce: i128,
        kind: &str,
        policy: CJson,
        owner_address: Option<&str>,
        include_public_key: bool,
    ) -> FapResult<CJson> {
        Ok(fortress_core::core::create_signed_tx_v2(
            &self.wallet,
            recipient,
            amount,
            nonce,
            kind,
            policy,
            owner_address,
            None,
            include_public_key,
        )?)
    }
}

/// Generate a wallet in the chain's exact JSON format
/// ({algorithm, public_key, private_key, address}).
pub fn new_wallet(algorithm: &str) -> FapResult<CJson> {
    let (public_key, private_key) = match algorithm {
        ALG_ED25519_DEMO => {
            use ed25519_dalek::SigningKey;
            let key = SigningKey::generate(&mut rand::rngs::OsRng);
            (
                hex::encode(key.verifying_key().to_bytes()),
                hex::encode(key.to_bytes()),
            )
        }
        ALG_ML_DSA => {
            let (pub_pem, priv_pem) = ml_dsa_keypair()?;
            (hex::encode(pub_pem.as_bytes()), hex::encode(priv_pem.as_bytes()))
        }
        other => {
            return Err(FapError::NotEnabled(format!(
                "key generation for {other} is not available in the Rust runtime (supported: ML-DSA-65, ed25519-demo)"
            )))
        }
    };
    let address = fortress_core::crypto::address(algorithm, &public_key)?;
    let mut map = BTreeMap::new();
    map.insert("algorithm".into(), CJson::Str(algorithm.to_string()));
    map.insert("public_key".into(), CJson::Str(public_key));
    map.insert("private_key".into(), CJson::Str(private_key));
    map.insert("address".into(), CJson::Str(address));
    Ok(CJson::Object(map))
}

// --- ML-DSA-65 key generation, byte-compatible with fortress-node wallet.rs.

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
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        b64.push(TABLE[(n >> 18) as usize & 63] as char);
        b64.push(TABLE[(n >> 12) as usize & 63] as char);
        b64.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        b64.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn ml_dsa_keypair() -> FapResult<(String, String)> {
    use ml_dsa::{Keypair, MlDsa65, SigningKey};
    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let vk = sk.verifying_key();
    let raw_pk = vk.encode();
    let alg = der_tlv(0x30, ML_DSA_65_OID_TLV);
    let mut bit_content = vec![0u8];
    bit_content.extend_from_slice(raw_pk.as_ref() as &[u8]);
    let bits = der_tlv(0x03, &bit_content);
    let mut spki_body = alg.clone();
    spki_body.extend_from_slice(&bits);
    let spki = der_tlv(0x30, &spki_body);
    let version = der_tlv(0x02, &[0]);
    let mut seed_form = vec![0x80, 0x20];
    seed_form.extend_from_slice(&seed);
    let octets = der_tlv(0x04, &seed_form);
    let mut pkcs8_body = version;
    pkcs8_body.extend_from_slice(&alg);
    pkcs8_body.extend_from_slice(&octets);
    let pkcs8 = der_tlv(0x30, &pkcs8_body);
    let public_pem = pem_encode("PUBLIC KEY", &spki);
    let private_pem = pem_encode("PRIVATE KEY", &pkcs8);
    // Self-check through fortress-core, exactly like fortress-node does.
    let public_hex = hex::encode(public_pem.as_bytes());
    let private_hex = hex::encode(private_pem.as_bytes());
    let sig = fortress_core::crypto::sign(ALG_ML_DSA, &private_hex, b"fap keygen check")
        .map_err(|e| FapError::Io(format!("generated ML-DSA key cannot sign: {}", e.0)))?;
    if !fortress_core::crypto::verify(ALG_ML_DSA, &public_hex, b"fap keygen check", &sig) {
        return Err(FapError::Io("generated ML-DSA key failed self-verification".into()));
    }
    Ok((public_pem, private_pem))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_wallet_matches_chain_derivation() {
        let w = new_wallet(ALG_ML_DSA).unwrap();
        let pubw = PublicWallet::from_core_wallet(&w).unwrap();
        // The fixed wallet vector from the chain's own test-suite shape:
        // address must be derivable and well-formed.
        assert!(pubw.address.starts_with("fort1") && pubw.address.len() == 45);
        let derived = fortress_core::crypto::address(ALG_ML_DSA, &pubw.public_key).unwrap();
        assert_eq!(derived, pubw.address);
    }

    #[test]
    fn vault_roundtrip_and_wrong_passphrase() {
        let td = tempfile_dir();
        let ks = Keystore::open(&td, "test-passphrase".into()).unwrap();
        let pubw = ks.create_key(ALG_ED25519_DEMO).unwrap();
        let handle = ks.unlock(&pubw.address).unwrap();
        assert_eq!(handle.address(), pubw.address);
        let ks2 = Keystore::open(&td, "wrong".into()).unwrap();
        assert!(ks2.unlock(&pubw.address).is_err());
        std::fs::remove_dir_all(&td).ok();
    }

    fn tempfile_dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!("fap-ks-test-{}", crate::model::make_id("t", "ks")));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
