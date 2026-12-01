//! Agent call capabilities — port of `fortress/agent_capability.py`.

use crate::forte::{flatten_code, is_address};
use crate::json::Json;
use crate::Reject;
use std::collections::BTreeSet;

pub const MAX_CALL_GAS: i128 = 2048;

fn method_name_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

#[derive(Clone, Debug)]
pub struct AgentCallScope {
    pub allowed: Vec<(String, Vec<String>)>,
    pub max_calls: i128,
    pub max_call_gas: i128,
}

impl AgentCallScope {
    /// `AgentCallScope.from_grant`: None when no capability keys are
    /// present at all; Reject (CapabilityError) on partial/invalid grants.
    pub fn from_grant(grant: &Json) -> Result<Option<AgentCallScope>, Reject> {
        let map = grant.as_map().ok_or_else(|| Reject::new("invalid agent grant"))?;
        let opts = ["allowed_calls", "max_calls", "max_call_gas"];
        let supplied: Vec<&str> = opts
            .iter()
            .filter(|k| map.contains_key(**k))
            .cloned()
            .collect();
        if supplied.is_empty() {
            return Ok(None);
        }
        if supplied.len() != 3 {
            return Err(Reject::new(
                "AI contract capability requires allowed_calls, max_calls and max_call_gas",
            ));
        }
        let raw = map["allowed_calls"]
            .as_list()
            .ok_or_else(|| Reject::new("AI contract allowlist must contain 1..8 contracts"))?;
        if raw.is_empty() || raw.len() > 8 {
            return Err(Reject::new("AI contract allowlist must contain 1..8 contracts"));
        }
        let mut pairs = Vec::new();
        let mut seen = BTreeSet::new();
        for item in raw {
            let entry = item
                .as_map()
                .ok_or_else(|| Reject::new("invalid AI contract scope entry"))?;
            if entry.len() != 2
                || !entry.contains_key("contract")
                || !entry.contains_key("methods")
            {
                return Err(Reject::new("invalid AI contract scope entry"));
            }
            let dest = entry["contract"]
                .as_str()
                .ok_or_else(|| Reject::new("invalid or duplicate AI contract address"))?;
            if !is_address(dest) || !seen.insert(dest.to_string()) {
                return Err(Reject::new("invalid or duplicate AI contract address"));
            }
            let methods = entry["methods"]
                .as_list()
                .ok_or_else(|| Reject::new("invalid AI contract methods"))?;
            if methods.is_empty()
                || methods.len() > 16
                || methods.iter().any(|m| {
                    !matches!(m, Json::Str(s) if method_name_ok(s))
                })
                || {
                    let mut uniq = BTreeSet::new();
                    methods.iter().any(|m| !uniq.insert(m.as_str().unwrap_or("")))
                }
            {
                return Err(Reject::new("invalid AI contract methods"));
            }
            pairs.push((
                dest.to_string(),
                methods
                    .iter()
                    .map(|m| m.as_str().unwrap().to_string())
                    .collect(),
            ));
        }
        let calls = map["max_calls"]
            .as_int()
            .ok_or_else(|| Reject::new("invalid AI call budget"))?;
        if !(1..=10_000).contains(&calls) {
            return Err(Reject::new("invalid AI call budget"));
        }
        let gas = map["max_call_gas"]
            .as_int()
            .ok_or_else(|| Reject::new("invalid AI gas ceiling"))?;
        if !(1..=MAX_CALL_GAS).contains(&gas) {
            return Err(Reject::new("invalid AI gas ceiling"));
        }
        Ok(Some(AgentCallScope {
            allowed: pairs,
            max_calls: calls,
            max_call_gas: gas,
        }))
    }

    pub fn authorize(
        &self,
        contract: &str,
        method: &str,
        gas_limit: &Json,
        calls_used: &Json,
    ) -> Result<(), Reject> {
        if !self
            .allowed
            .iter()
            .any(|(addr, methods)| addr == contract && methods.iter().any(|m| m == method))
        {
            return Err(Reject::new("AI contract method not allowed"));
        }
        let gas = gas_limit
            .as_int()
            .ok_or_else(|| Reject::new("AI contract gas limit exceeded"))?;
        if gas < 1 || gas > self.max_call_gas {
            return Err(Reject::new("AI contract gas limit exceeded"));
        }
        let used = calls_used
            .as_int()
            .ok_or_else(|| Reject::new("AI contract call budget exhausted"))?;
        if used < 0 || used >= self.max_calls {
            return Err(Reject::new("AI contract call budget exhausted"));
        }
        Ok(())
    }

    pub fn authorize_call_graph(
        &self,
        contracts: &Json,
        contract: &str,
        method: &str,
    ) -> Result<(), Reject> {
        let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
        self.walk(contracts, contract, method, 0, &mut visited)
    }

    fn walk(
        &self,
        contracts: &Json,
        target: &str,
        function: &str,
        depth: usize,
        visited: &mut BTreeSet<(String, String)>,
    ) -> Result<(), Reject> {
        let allowed_methods: Vec<&str> = self
            .allowed
            .iter()
            .filter(|(addr, _)| addr == target)
            .flat_map(|(_, methods)| methods.iter().map(|m| m.as_str()))
            .collect();
        if depth > 4 || !allowed_methods.contains(&function) {
            return Err(Reject::new("AI nested contract method not allowed"));
        }
        if !visited.insert((target.to_string(), function.to_string())) {
            return Ok(());
        }
        let record = contracts
            .get(target)
            .ok_or_else(|| Reject::new("AI nested contract target missing"))?;
        let program = record
            .get("program")
            .ok_or_else(|| Reject::new("AI nested contract target missing"))?;
        let functions = program
            .get("functions")
            .and_then(|f| f.as_map())
            .ok_or_else(|| Reject::new("AI nested contract function missing"))?;
        let entry = functions
            .get(function)
            .ok_or_else(|| Reject::new("AI nested contract function missing"))?;
        let code = entry.get("code").cloned().unwrap_or(Json::Null);
        if crate::forte::contains_resource_send(&code) {
            return Err(Reject::new("delegated contract calls cannot send resources"));
        }
        let mut flat = Vec::new();
        flatten_code(&code, &mut flat);
        for inst in flat {
            if let Json::List(parts) = inst {
                if parts.len() >= 3 && parts[0].as_str() == Some("INVOKE") {
                    let next_target = parts[1].as_str().unwrap_or("");
                    let next_fn = parts[2].as_str().unwrap_or("");
                    self.walk(contracts, next_target, next_fn, depth + 1, visited)?;
                }
            }
        }
        Ok(())
    }
}
