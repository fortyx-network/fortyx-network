//! `NearBridgeCoordinator` -- port of the coordinator state
//! machine in `fortress/near_bridge.py` (mirrors the Solana
//! coordinator).  The internal chain state enters as a
//! [`crate::chain_state::ChainStateView`].

use base64::Engine;
use serde_json::{json, Value as SValue};

use crate::canonical::Json;
use crate::chain_state::{BridgeLock, ChainStateView};
use crate::internal::{self, LockRef, ReleasePolicy};
use crate::near::{
    attest_bridge, attest_native, check_bridge_attestations, check_native_attestations,
    function_call_action, mint_message, parse_b58_hash32, parse_mint_message, release_message,
    sign_transaction, validate_account_id, verify_intent, NearAttesterSet, DEFAULT_GAS, MINT_GAS,
};
use crate::near_rpc::NearRpcLike;
use crate::wallet::Wallet;
use crate::{hex_encode, BridgeError, Result};

fn obj_get<'a>(value: &'a Json, key: &str) -> Option<&'a Json> {
    match value {
        Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn obj_str(value: &Json, key: &str) -> String {
    match obj_get(value, key) {
        Some(Json::Str(s)) => s.clone(),
        _ => String::new(),
    }
}

fn obj_int(value: &Json, key: &str) -> i128 {
    match obj_get(value, key) {
        Some(Json::Int(n)) => *n,
        _ => -1,
    }
}

/// The mint package of `build_mint_package` (Python dict shape:
/// message as hex).
#[derive(Debug, Clone, PartialEq)]
pub struct NearMintPackage {
    pub lock_id: String,
    pub amount: u64,
    pub dest_account: String,
    pub message: Vec<u8>,
    pub native_attestations: Vec<Json>,
    pub bridge_attestations: Vec<Json>,
}

impl NearMintPackage {
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("lock_id".into(), Json::from(self.lock_id.as_str())),
            ("amount".into(), Json::from(self.amount)),
            ("dest_account".into(), Json::from(self.dest_account.as_str())),
            ("message".into(), Json::from(hex_encode(&self.message))),
            (
                "native_attestations".into(),
                Json::Array(self.native_attestations.clone()),
            ),
            (
                "bridge_attestations".into(),
                Json::Array(self.bridge_attestations.clone()),
            ),
        ])
    }
}

/// The burn package of `verify_burn_package`.
#[derive(Debug, Clone, PartialEq)]
pub struct NearBurnPackage {
    pub lock_id: String,
    pub amount: u64,
    pub owner: String,
    pub burn_tx_hash: String,
    pub burner: String,
    pub message: Vec<u8>,
    pub native_attestations: Vec<Json>,
}

impl NearBurnPackage {
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("lock_id".into(), Json::from(self.lock_id.as_str())),
            ("amount".into(), Json::from(self.amount)),
            ("owner".into(), Json::from(self.owner.as_str())),
            ("burn_tx_hash".into(), Json::from(self.burn_tx_hash.as_str())),
            ("burner".into(), Json::from(self.burner.as_str())),
            ("message".into(), Json::from(hex_encode(&self.message))),
            (
                "native_attestations".into(),
                Json::Array(self.native_attestations.clone()),
            ),
        ])
    }
}

pub struct NearBridgeCoordinator {
    pub contract_account: String,
    pub attesters: NearAttesterSet,
    /// lock_id -> verified intent payload.
    pub intents: Vec<(String, Json)>,
    /// lock_id -> mint package.
    pub mint_packages: Vec<(String, NearMintPackage)>,
    /// lock_id -> verified burn package.
    pub burns: Vec<(String, NearBurnPackage)>,
}

impl NearBridgeCoordinator {
    pub fn new(contract_account: &str, attesters: NearAttesterSet) -> Result<Self> {
        let contract_account = validate_account_id(contract_account)?.to_string();
        Ok(NearBridgeCoordinator {
            contract_account,
            attesters,
            intents: Vec::new(),
            mint_packages: Vec::new(),
            burns: Vec::new(),
        })
    }

    fn intent(&self, lock_id: &str) -> Option<&Json> {
        self.intents
            .iter()
            .find(|(id, _)| id == lock_id)
            .map(|(_, payload)| payload)
    }

    /// `expected_lock_id`
    pub fn expected_lock_id(&self, state: &ChainStateView, owner: &str, nonce: i128) -> String {
        internal::lock_id_for(state.genesis_hash.as_deref(), owner, nonce)
    }

    /// `register_intent`
    pub fn register_intent(&mut self, intent: &Json) -> Result<Json> {
        let payload = verify_intent(intent)?;
        if obj_str(&payload, "dest_contract") != self.contract_account {
            return Err(BridgeError::new(
                "intent targets a different bridge contract",
            ));
        }
        let lock_id = obj_str(&payload, "lock_id");
        if let Some(existing) = self.intent(&lock_id) {
            if *existing != payload {
                return Err(BridgeError::new(
                    "conflicting intent already registered for lock",
                ));
            }
        } else {
            self.intents.push((lock_id, payload.clone()));
        }
        Ok(payload)
    }

    /// `check_lock_for_near`
    pub fn check_lock_for_near<'a>(
        &self,
        state: &'a ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
    ) -> Result<&'a BridgeLock> {
        let lock = state
            .get_lock(lock_id)
            .ok_or_else(|| BridgeError::new("unknown internal bridge lock"))?;
        let intent = self
            .intent(lock_id)
            .ok_or_else(|| BridgeError::new("no NEAR intent registered for this lock"))?;
        if lock.dest_evm != internal::near_gateway_evm_address() {
            return Err(BridgeError::new(
                "lock destination is not the NEAR gateway",
            ));
        }
        if lock.status != "minted" {
            return Err(BridgeError::new("internal lock is not in minted state"));
        }
        if lock.owner != obj_str(intent, "owner")
            || lock.amount as i128 != obj_int(intent, "amount")
            || obj_str(intent, "genesis") != genesis_hash
        {
            return Err(BridgeError::new(
                "lock does not match the registered intent",
            ));
        }
        Ok(lock)
    }

    // -- outbound ------------------------------------------------------

    /// `build_mint_package`; credentials are (native wallet,
    /// bridge seed) pairs.
    pub fn build_mint_package(
        &mut self,
        state: &ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
        credentials: &[(&Wallet, [u8; 32])],
    ) -> Result<NearMintPackage> {
        let lock = self.check_lock_for_near(state, genesis_hash, lock_id)?;
        let (amount, dest_account) = {
            let intent = self.intent(lock_id).expect("intent checked above");
            (
                lock.amount,
                obj_str(intent, "dest_account"),
            )
        };
        let _ = amount;
        let message = mint_message(
            genesis_hash,
            lock_id,
            lock.amount,
            &dest_account,
            &self.contract_account,
        )?;
        let mut native_records = Vec::with_capacity(credentials.len());
        for (wallet, _) in credentials {
            native_records.push(attest_native(wallet, &message)?);
        }
        check_native_attestations(
            &self.attesters,
            &message,
            &Json::Array(native_records.clone()),
        )?;
        let mut bridge_records = Vec::with_capacity(credentials.len());
        for (_, seed) in credentials {
            bridge_records.push(attest_bridge(seed, &message)?);
        }
        check_bridge_attestations(
            &self.attesters,
            &message,
            &Json::Array(bridge_records.clone()),
        )?;
        let package = NearMintPackage {
            lock_id: lock_id.to_string(),
            amount: lock.amount,
            dest_account,
            message,
            native_attestations: native_records,
            bridge_attestations: bridge_records,
        };
        if let Some(slot) = self.mint_packages.iter_mut().find(|(id, _)| id == lock_id) {
            slot.1 = package.clone();
        } else {
            self.mint_packages
                .push((lock_id.to_string(), package.clone()));
        }
        Ok(package)
    }

    /// `mint_call_args` -- function-call arguments for the
    /// contract's `mint_wrapped`.
    pub fn mint_call_args(&self, package: &NearMintPackage) -> Result<Json> {
        let parsed = parse_mint_message(&package.message)?;
        let attestations: Vec<Json> = package
            .bridge_attestations
            .iter()
            .map(|record| {
                Json::Object(vec![
                    ("public_key".into(), Json::from(obj_str(record, "public_key"))),
                    ("signature".into(), Json::from(obj_str(record, "signature"))),
                ])
            })
            .collect();
        Ok(Json::Object(vec![
            ("genesis".into(), Json::from(parsed.genesis.as_str())),
            ("lock_id".into(), Json::from(package.lock_id.as_str())),
            ("amount".into(), Json::from(package.amount.to_string())),
            ("dest".into(), Json::from(package.dest_account.as_str())),
            ("attestations".into(), Json::Array(attestations)),
        ]))
    }

    /// `build_mint_transaction` -- returns (tx bytes, tx hash b58).
    pub fn build_mint_transaction(
        &self,
        relayer_account: &str,
        relayer_seed: &[u8; 32],
        nonce: u64,
        block_hash: &[u8; 32],
        package: &NearMintPackage,
    ) -> Result<(Vec<u8>, String)> {
        let action = function_call_action(
            "mint_wrapped",
            &self.mint_call_args(package)?,
            MINT_GAS,
            0,
        );
        sign_transaction(
            relayer_seed,
            relayer_account,
            nonce,
            &self.contract_account,
            block_hash,
            &[action],
        )
    }

    // -- inbound -------------------------------------------------------

    /// `build_burn_transaction` -- returns (tx bytes, tx hash b58).
    pub fn build_burn_transaction(
        &self,
        holder_account: &str,
        holder_seed: &[u8; 32],
        nonce: u64,
        block_hash: &[u8; 32],
        lock_id: &str,
        amount: u64,
        fortyx_owner: &str,
    ) -> Result<(Vec<u8>, String)> {
        let args = Json::Object(vec![
            ("lock_id".into(), Json::from(lock_id)),
            ("amount".into(), Json::from(amount.to_string())),
            ("fortyx_owner".into(), Json::from(fortyx_owner)),
        ]);
        let action = function_call_action("burn_for_release", &args, DEFAULT_GAS, 0);
        sign_transaction(
            holder_seed,
            holder_account,
            nonce,
            &self.contract_account,
            block_hash,
            &[action],
        )
    }

    /// `verify_burn_package`
    pub fn verify_burn_package<R: NearRpcLike>(
        &mut self,
        rpc: &mut R,
        genesis_hash: &str,
        lock_id: &str,
        burn_tx_hash_b58: &str,
        native_records: &Json,
    ) -> Result<NearBurnPackage> {
        let intent = self
            .intent(lock_id)
            .cloned()
            .ok_or_else(|| BridgeError::new("no NEAR intent registered for this lock"))?;
        let amount = obj_int(&intent, "amount") as u64;
        let owner = obj_str(&intent, "owner");
        let dest_account = obj_str(&intent, "dest_account");
        let burn_hash = parse_b58_hash32(burn_tx_hash_b58, "NEAR burn transaction hash")?;
        let tx = rpc.tx_status(burn_tx_hash_b58, &dest_account)?;
        let tx = match tx {
            Some(tx) => tx,
            None => return Err(BridgeError::new("NEAR burn transaction not found")),
        };
        let status = &tx["status"];
        let succeeded = status.is_object()
            && (status.get("SuccessValue").is_some()
                || status.get("SuccessReceiptId").is_some());
        if !succeeded {
            return Err(BridgeError::new("NEAR burn transaction did not succeed"));
        }
        let view = &tx["transaction"];
        if view["receiver_id"].as_str() != Some(self.contract_account.as_str()) {
            return Err(BridgeError::new(
                "NEAR burn was not sent to the bridge contract",
            ));
        }
        let mut matched = false;
        if let Some(actions) = view["actions"].as_array() {
            for action in actions {
                let call = action.get("FunctionCall");
                let call = match call {
                    Some(c) if c["method_name"].as_str() == Some("burn_for_release") => c,
                    _ => continue,
                };
                let args: SValue = (|| {
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(call["args"].as_str()?)
                        .ok()?;
                    serde_json::from_slice(&raw).ok()
                })()
                .ok_or_else(|| BridgeError::new("unparseable burn arguments"))?;
                if args["lock_id"].as_str() == Some(lock_id)
                    && args["amount"].as_str() == Some(amount.to_string().as_str())
                    && args["fortyx_owner"].as_str() == Some(owner.as_str())
                {
                    matched = true;
                }
            }
        }
        if !matched {
            return Err(BridgeError::new(
                "no matching burn_for_release call in NEAR tx",
            ));
        }
        let record = rpc.call_function(
            &self.contract_account,
            "get_burn_record",
            &json!({"lock_id": lock_id}),
        )?;
        let record = match record {
            Some(r) => r,
            None => return Err(BridgeError::new("NEAR burn record missing")),
        };
        let record_amount: i128 = match &record["amount"] {
            SValue::Number(n) => n.as_i64().map(|v| v as i128).unwrap_or(-1),
            SValue::String(s) => s.parse::<i128>().unwrap_or(-1),
            _ => -1,
        };
        if record_amount != amount as i128
            || record["burner"].as_str() != Some(dest_account.as_str())
            || record["fortyx_owner"].as_str() != Some(owner.as_str())
        {
            return Err(BridgeError::new(
                "NEAR burn record does not match the intent",
            ));
        }
        let message = release_message(genesis_hash, lock_id, amount, &burn_hash, &owner)?;
        check_native_attestations(&self.attesters, &message, native_records)?;
        let package = NearBurnPackage {
            lock_id: lock_id.to_string(),
            amount,
            owner,
            burn_tx_hash: burn_tx_hash_b58.to_string(),
            burner: record["burner"].as_str().unwrap_or("").to_string(),
            message,
            native_attestations: match native_records {
                Json::Array(items) => items.clone(),
                _ => vec![],
            },
        };
        if let Some(slot) = self.burns.iter_mut().find(|(id, _)| id == lock_id) {
            slot.1 = package.clone();
        } else {
            self.burns.push((lock_id.to_string(), package.clone()));
        }
        Ok(package)
    }

    /// `attest_release_message` -- validator-side helper for the
    /// inbound leg.
    pub fn attest_release_message(
        &self,
        wallet: &Wallet,
        genesis_hash: &str,
        lock_id: &str,
        burn_tx_hash_b58: &str,
    ) -> Result<Json> {
        let intent = self
            .intent(lock_id)
            .ok_or_else(|| BridgeError::new("no NEAR intent registered for this lock"))?;
        let burn_hash = parse_b58_hash32(burn_tx_hash_b58, "NEAR burn transaction hash")?;
        let message = release_message(
            genesis_hash,
            lock_id,
            obj_int(intent, "amount") as u64,
            &burn_hash,
            &obj_str(intent, "owner"),
        )?;
        attest_native(wallet, &message)
    }

    /// `build_release_policy`
    pub fn build_release_policy(
        &self,
        state: &ChainStateView,
        genesis_hash: &str,
        lock_id: &str,
        validator_wallets: &[Wallet],
    ) -> Result<ReleasePolicy> {
        let package = self
            .burns
            .iter()
            .find(|(id, _)| id == lock_id)
            .map(|(_, p)| p)
            .ok_or_else(|| BridgeError::new("no verified NEAR burn package for this lock"))?;
        let lock = state.get_lock(lock_id);
        let ready = lock.map_or(false, |lock| {
            lock.status == "burned"
                && lock.amount == package.amount
                && lock.owner == package.owner
        });
        if !ready {
            return Err(BridgeError::new(
                "internal lock is not ready for release",
            ));
        }
        let lock = lock.expect("readiness checked above");
        let lock_ref = LockRef {
            id: &lock.id,
            amount: lock.amount,
            owner: &lock.owner,
            dest_evm: &lock.dest_evm,
        };
        let mut records = Vec::with_capacity(validator_wallets.len());
        for wallet in validator_wallets {
            records.push(internal::attest(
                wallet,
                Some(genesis_hash),
                "release",
                &lock_ref,
            )?);
        }
        Ok(ReleasePolicy {
            lock_id: lock_id.to_string(),
            attestations: records,
        })
    }
}
