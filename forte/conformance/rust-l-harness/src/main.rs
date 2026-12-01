//! Minimal driver around the copied Rust-L verifier modules.
//! Usage: rust-l-harness forte-verify  (program JSON on stdin)
//! Prints {"ok":true} or {"ok":false,"error": "..."} like fortress-core-cli.
mod forte;
mod json;

/// Stub carrying only the constant forte.rs references
/// (`crate::crypto::PQC`, value copied from fortress-core crypto.rs line 19).
/// `required_algorithm` is not exercised by this verify-only harness.
mod crypto {
    pub const PQC: &str = "ML-DSA-65";
}

use std::io::Read;

#[derive(Debug)]
pub struct Reject(pub String);

impl Reject {
    pub fn new(message: impl Into<String>) -> Reject {
        Reject(message.into())
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "'")
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode != "forte-verify" {
        eprintln!("usage: rust-l-harness forte-verify");
        std::process::exit(2);
    }
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("stdin");
    let program = match json::Json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(&e));
            std::process::exit(1);
        }
    };
    match forte::verify_program(&program) {
        Ok(()) => println!("{{\"ok\":true}}"),
        Err(e) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(&e.0));
            std::process::exit(1);
        }
    }
}
