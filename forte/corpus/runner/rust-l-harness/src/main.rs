//! Minimal harness that compiles the UNMODIFIED Rust-L verifier sources
//! (fortress-core/src/json.rs and fortress-core/src/forte.rs from
//! app-v182-src) via #[path] includes, exposing the same stdin/stdout
//! protocol as fortress-core-cli's `forte-verify` mode:
//!   stdin: program JSON; stdout: {"ok":true} or {"ok":false,"error":"..."}
//! Only scaffolding (Reject, crypto::PQC) is reproduced here; both are
//! one-line definitions copied from the original lib.rs / crypto.rs.
use std::io::Read;

pub struct Reject(pub String);

impl Reject {
    pub fn new(message: impl Into<String>) -> Reject {
        Reject(message.into())
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reject: {}", self.0)
    }
}

impl std::fmt::Debug for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reject({:?})", self.0)
    }
}

pub mod crypto {
    pub const PQC: &str = "ML-DSA-65";
}

#[path = "/home/hatch/workspace/fortyx/app-v182-src/rust/fortress-core/src/json.rs"]
pub mod json;

#[path = "/home/hatch/workspace/fortyx/app-v182-src/rust/fortress-core/src/forte.rs"]
pub mod forte;

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let mut text = String::new();
    if std::io::stdin().read_to_string(&mut text).is_err() {
        println!("{{\"ok\":false,\"error\":\"read stdin failed\"}}");
        std::process::exit(1);
    }
    let program = match json::Json::parse(&text) {
        Ok(v) => v,
        Err(e) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", escape(&e));
            std::process::exit(1);
        }
    };
    match forte::verify_program(&program) {
        Ok(()) => println!("{{\"ok\":true}}"),
        Err(e) => {
            println!("{{\"ok\":false,\"error\":\"{}\"}}", escape(&e.0));
            std::process::exit(1);
        }
    }
}
