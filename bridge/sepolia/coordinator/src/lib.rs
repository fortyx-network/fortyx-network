//! FORTYX <-> Ethereum Sepolia bridge lab coordinator (TESTNET ONLY).

pub mod coord;
pub mod eth;
pub mod gateway;
pub mod lab;
pub mod mock;
pub mod rpc;
pub mod transport;

/// serde helper: u128 as a decimal string (JSON-safe).
pub mod u128s {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        s.parse::<u128>().map_err(serde::de::Error::custom)
    }
}
