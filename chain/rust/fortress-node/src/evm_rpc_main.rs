//! fortress-evm-rpc — v1.8.0 Ethereum JSON-RPC front end for a flag-on
//! (`evm_mode = "evm-cancun-v1"`) FORTYX devnet. Separate process; it
//! shares the validator/coordinator code of fortress-node (same source
//! modules) and talks to the validators over their normal HTTP(S)/mTLS
//! endpoints. It never holds validator keys.
//!
//! Commands:
//!   serve --home DIR [--port P] [--bind 127.0.0.1]
//!       JSON-RPC on loopback (default 127.0.0.1:47945). Accepted
//!       `eth_sendRawTransaction`s are pre-validated against head + queue
//!       and finalized through BFT by this process acting as coordinator.
//!       Every finalized block is re-executed locally (same consensus
//!       code) to index receipts/logs; a header-hash mismatch is fatal.
//!   fund --home DIR --to 0xADDR --amount N
//!       Native `evm_fund` from the devnet faucet to an EVM address,
//!       finalized through BFT (run before/without a serving RPC).
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]

mod admission;
mod coordinator;
mod evm_rpc;
mod exec;
mod guard;
mod http;
mod node;
mod p2p;
mod sjson;
mod tls;
mod wallet;

fn main() {
    // Same process-level TLS provider as fortress-node (mTLS to validators).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(evm_rpc::main(&args));
}
