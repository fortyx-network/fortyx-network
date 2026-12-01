//! Shared E2E scenario: a fresh isolated testnet (fortress-core in-process),
//! an ML-DSA-65 owner, a deployed FORTE counter contract, and a FAP runtime
//! with one agent. Mirrors the v1.9.0 agent-network smoke scenario
//! (deploy → grant → agent call) at the Rust-core level.

use fortress_fap::chain::{ChainClient, LocalChainClient};
use fortress_fap::convert::core_obj;
use fortress_fap::keystore::{self, Keystore, SignerHandle};
use fortress_fap::llm::LlmBudget;
use fortress_fap::model::AgentRecord;
use fortress_fap::runtime::Runtime;
use fortress_core::json::Json as CJson;
use std::path::PathBuf;
use std::sync::Arc;

/// The AICounter program, compiled with the chain's own FORTE compiler
/// (fortress/forte_contract.py `compile_contract`) from:
/// `contract AICounter { state n: u64 = 0; pub fn add(by: u64) -> u64
///  { set n = n + by; return n; } fn reset() { set n = 0; } }`
pub const COUNTER_PROGRAM: &str = r#"{"version": 2, "name": "AICounter", "state": {"n": {"type": "u64", "initial": 0}}, "events": {}, "invariants": [], "functions": {"add": {"visibility": "public", "params": {"by": "u64"}, "code": [["LOAD_STATE", "n"], ["LOAD_ARG", "by"], ["ADD"], ["STORE_STATE", "n"], ["LOAD_STATE", "n"], ["RETURN"]], "return_type": "u64", "mode": "write", "effects": {"reads": ["n"], "writes": ["n"], "events": []}}, "reset": {"visibility": "owner", "params": {}, "code": [["PUSH_UINT", 0], ["STORE_STATE", "n"]], "return_type": null, "mode": "write", "effects": {"reads": [], "writes": ["n"], "events": []}}}, "code_hash": "6752a102d2d557c9456e6f22705afd02070180198f7622a80821606f42c4959a"}"#;

pub struct Scenario {
    pub dir: PathBuf,
    pub chain: Arc<LocalChainClient>,
    pub owner: SignerHandle,
    pub owner_address: String,
    pub contract: String,
    pub recipient: String,
    pub runtime: Arc<Runtime>,
    pub agent: AgentRecord,
}

pub fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fap-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Owner-signed tx submitted straight to the chain (deploy/grant/revoke).
pub fn owner_tx(chain: &LocalChainClient, owner: &SignerHandle, kind: &str, recipient: &str, amount: i128, policy: CJson) {
    let nonce = chain.nonce(owner.address()).unwrap();
    let tx = owner
        .sign_tx_v2(recipient, amount, nonce as i128, kind, policy, None, true)
        .unwrap_or_else(|e| panic!("owner sign {kind}: {e}"));
    chain.submit(&tx).unwrap_or_else(|e| panic!("owner submit {kind}: {e}"));
}

pub fn grant_policy(agent: &AgentRecord, contract: &str, recipient: &str, expires_height: i64, max_calls: i64) -> CJson {
    fortress_fap::convert::to_core(&serde_json::json!({
        "algorithm": agent.algorithm,
        "public_key": agent.public_key,
        "max_transfer": 5,
        "max_total": 10,
        "expires_height": expires_height,
        "allow_recipients": [recipient],
        "allowed_calls": [{"contract": contract, "methods": ["add"]}],
        "max_calls": max_calls,
        "max_call_gas": 300
    }))
    .unwrap()
}

impl Scenario {
    /// Full setup with a live grant (max_calls as given, expiry height 100).
    pub async fn setup(tag: &str, max_calls: i64) -> Scenario {
        Self::setup_with_budget(tag, max_calls, LlmBudget::default()).await
    }

    pub async fn setup_with_budget(tag: &str, max_calls: i64, budget: LlmBudget) -> Scenario {
        let dir = temp_dir(tag);
        let keys_dir = dir.join("keys");
        let keystore = Keystore::open(&keys_dir, "test-passphrase".into()).unwrap();
        let owner_pub = keystore.create_key(keystore::ALG_ML_DSA).unwrap();
        let owner_address = owner_pub.address.clone();
        let owner_wallet = core_obj(vec![
            ("algorithm", CJson::Str(owner_pub.algorithm.clone())),
            ("public_key", CJson::Str(owner_pub.public_key.clone())),
            ("address", CJson::Str(owner_pub.address.clone())),
        ]);
        let validators: Vec<CJson> = (0..4)
            .map(|_| keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap())
            .collect();
        let chain = Arc::new(LocalChainClient::new(&owner_wallet, validators, 1_000_000).unwrap());
        let owner = keystore.unlock(&owner_address).unwrap();

        // Deploy the counter contract (owner's first tx: nonce 1).
        let program: serde_json::Value = serde_json::from_str(COUNTER_PROGRAM).unwrap();
        let policy = core_obj(vec![("program", fortress_fap::convert::to_core(&program).unwrap())]);
        let deploy_nonce = chain.nonce(&owner_address).unwrap();
        let contract = fortress_core::forte::derived_address(&owner_address, deploy_nonce as i128).unwrap();
        owner_tx(&chain, &owner, "deploy_contract", &owner_address, 0, policy);
        assert!(chain.contracts_snapshot().unwrap().get(&contract).is_some(), "contract deployed");

        // A plain recipient wallet for transfers.
        let recipient_wallet = keystore::new_wallet(keystore::ALG_ED25519_DEMO).unwrap();
        let recipient = recipient_wallet.get("address").and_then(|v| v.as_str()).unwrap().to_string();

        // Runtime + agent, then the on-chain grant for that agent key.
        let runtime = Runtime::open(&dir, chain.clone(), "test-passphrase".into(), budget).await.unwrap();
        let agent = runtime
            .create_agent(&owner_address, "generic", "e2e-agent", keystore::ALG_ML_DSA)
            .await
            .unwrap();
        let grant = grant_policy(&agent, &contract, &recipient, 100, max_calls);
        owner_tx(&chain, &owner, "grant_agent", &owner_address, 0, grant);
        assert!(chain.grant(&owner_address).unwrap().is_some(), "grant installed");

        runtime.set_mode(fortress_fap::policy::RuntimeMode::TestnetWrite).await.unwrap();
        runtime.start_agent(&agent.agent_id).await.unwrap();

        Scenario { dir, chain, owner, owner_address, contract, recipient, runtime, agent }
    }

    pub fn counter_value(&self) -> i64 {
        let contracts = self.chain.contracts_snapshot().unwrap();
        contracts
            .get(&self.contract)
            .and_then(|c| c.get("storage"))
            .and_then(|s| s.get("n"))
            .and_then(|n| n.as_int())
            .unwrap_or(-1) as i64
    }

    pub fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn plan_instruction(plan: serde_json::Value) -> String {
    format!("Please execute this. PLAN: {}", serde_json::to_string(&plan).unwrap())
}
