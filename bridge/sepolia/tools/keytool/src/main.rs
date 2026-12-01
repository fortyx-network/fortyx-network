//! sepolia-keytool: generate a TESTNET-ONLY secp256k1 account.
//!
//! Usage: sepolia-keytool <keyfile-path>
//!
//! - Refuses to overwrite an existing key file.
//! - Writes the 32-byte private key as lowercase hex (no 0x) with
//!   file permissions 0600.
//! - Prints ONLY the EIP-55 checksummed Ethereum address to stdout.
//!   The private key is never printed, logged, or returned.

use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use k256::ecdsa::SigningKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use sha3::{Digest, Keccak256};

fn random_bytes(n: usize) -> std::io::Result<Vec<u8>> {
    let mut f = std::fs::File::open("/dev/urandom")?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn eip55(addr: &[u8; 20]) -> String {
    let lower = hex_encode(addr);
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_digit() {
            out.push(c);
        } else {
            let nibble = if i % 2 == 0 { hash[i / 2] >> 4 } else { hash[i / 2] & 0x0f };
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        }
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn address_of(signing: &SigningKey) -> String {
    let verify = signing.verifying_key();
    let point = verify.to_encoded_point(false);
    let pub_bytes = point.as_bytes(); // 0x04 || X || Y
    let hash = Keccak256::digest(&pub_bytes[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..]);
    eip55(&addr)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // Verify mode: re-derive the address from an existing key file
    // and compare (prints only MATCH / MISMATCH, never the key).
    if args.len() == 4 && args[1] == "--verify" {
        let text = std::fs::read_to_string(&args[2]).expect("read key file");
        let raw = hex_decode(&text).expect("key file is not hex");
        let signing = SigningKey::from_slice(&raw).expect("invalid secp256k1 key in file");
        let derived = address_of(&signing);
        if derived.eq_ignore_ascii_case(&args[3]) {
            println!("MATCH {derived}");
        } else {
            println!("MISMATCH derived={derived}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() != 2 {
        eprintln!("usage: sepolia-keytool <keyfile-path> | --verify <keyfile> <expected-address>");
        std::process::exit(2);
    }
    let path = Path::new(&args[1]);
    if path.exists() {
        eprintln!("refusing to overwrite existing key file: {}", path.display());
        std::process::exit(1);
    }
    // Generate a valid secp256k1 secret (retry on the astronomically
    // unlikely out-of-range draw).
    let signing = loop {
        let raw = random_bytes(32).expect("read /dev/urandom");
        if let Ok(sk) = SigningKey::from_slice(&raw) {
            break sk;
        }
    };
    let secret_bytes = signing.to_bytes();
    // Write the key file with restrictive permissions from the start.
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        opts.mode(0o600);
        let mut f = opts.open(path).expect("create key file");
        use std::io::Write;
        writeln!(f, "{}", hex_encode(&secret_bytes)).expect("write key file");
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 key file");

    println!("{}", address_of(&signing));
}
