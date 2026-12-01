//! Phase 4: signed agent-to-agent message bus.
//!
//! Every A2A message is an envelope signed by the sending agent's key.
//! The byte layout that is signed is fixed here (domain-separated,
//! length-prefixed fields, canonical payload JSON) so a signature can
//! never be reinterpreted for another message or another protocol.
//!
//! Delivery (`deliver`) is fail-closed and verifies, in order:
//! 1. the sender is a registered agent of this runtime and the
//!    recipient exists;
//! 2. identity binding: the sender record's `agent_id` equals the
//!    address derived from its registered public key — the same
//!    derivation the chain uses for the grant's `agent_address`;
//! 3. the signature verifies against that registered public key;
//! 4. on-chain cross-check: when the sender's owner holds a grant whose
//!    `agent_address` is this sender, the grant's public key must equal
//!    the registered key (key continuity with the on-chain identity);
//! 5. the sender is not under the local revocation latch (Capability);
//! 6. replay protection: the message id is not already in the
//!    recipient's persisted inbox.
//!
//! Only then is the message persisted into the recipient's inbox and
//! audit-logged on both sides. A `TaskRequest` additionally yields a
//! task-creation directive for the runtime (the legacy Phase 1
//! behaviour, now behind verification).

use crate::error::{FapError, FapResult};
use crate::model::{AgentMessage, AgentMessageKind, AgentRecord};
use crate::runtime::Shared;
use std::sync::Arc;

/// Domain separator for A2A envelope signatures.
pub const A2A_DOMAIN: &[u8] = b"fap-a2a-v1\0";

/// The exact bytes covered by an envelope signature.
pub fn signing_bytes(msg: &AgentMessage) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(A2A_DOMAIN);
    let push = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&(s.len() as u64).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    };
    push(&mut out, &msg.message_id);
    push(&mut out, &msg.from);
    push(&mut out, &msg.to);
    push(&mut out, msg.kind.as_str());
    // Canonical payload: serde_json maps are key-sorted (no
    // preserve_order), so this encoding is deterministic.
    push(&mut out, &serde_json::to_string(&msg.payload).unwrap_or_default());
    push(&mut out, &msg.sent_at.to_string());
    out
}

/// Sign a message with the sender's keystore key. The sender identity
/// in the message must match the key being used.
pub fn sign_message(shared: &Arc<Shared>, msg: &mut AgentMessage) -> FapResult<()> {
    let signer = shared.keystore.unlock(&msg.from)?;
    if signer.address() != msg.from {
        return Err(FapError::Denied(format!(
            "a2a: signing key address {} does not match claimed sender {}",
            signer.address(),
            msg.from
        )));
    }
    msg.signature = Some(signer.sign_message(&signing_bytes(msg))?);
    Ok(())
}

/// Pure identity + signature verification against a sender record.
/// Split out so tests (and future transports) can verify envelopes
/// without a running runtime.
pub fn verify_envelope(msg: &AgentMessage, sender: &AgentRecord) -> FapResult<()> {
    if sender.agent_id != msg.from {
        return Err(FapError::Denied(format!(
            "a2a: message claims sender {} but is checked against agent {}",
            msg.from, sender.agent_id
        )));
    }
    // Identity binding: the claimed id must be the address the chain
    // derives from the registered key (the grant's agent_address rule).
    let derived = fortress_core::crypto::address(&sender.algorithm, &sender.public_key)?;
    if derived != msg.from {
        return Err(FapError::Denied(format!(
            "a2a: sender identity mismatch: registered key derives {derived}, message claims {}",
            msg.from
        )));
    }
    let Some(sig) = &msg.signature else {
        return Err(FapError::Denied("a2a: unsigned message refused".into()));
    };
    if !fortress_core::crypto::verify(&sender.algorithm, &sender.public_key, &signing_bytes(msg), sig) {
        return Err(FapError::Denied(format!(
            "a2a: signature verification failed for message {} from {} (forged or tampered)",
            msg.message_id, msg.from
        )));
    }
    Ok(())
}

/// What a verified delivery asks the runtime to do next.
pub enum DeliveryEffect {
    /// Nothing further (commerce kinds are state-machine records; the
    /// commerce engine performs transitions itself and uses the bus as
    /// the signed evidence trail).
    None,
    /// Legacy Phase 1 behaviour: a verified TaskRequest creates a task
    /// on the recipient.
    CreateTask { instruction: String },
}

/// Verify and deliver a signed message: persist it into the
/// recipient's inbox and audit both sides. This is the *only* entry
/// point by which a message enters an agent's inbox.
pub async fn deliver(shared: &Arc<Shared>, msg: &AgentMessage) -> FapResult<DeliveryEffect> {
    let from_store = shared.store.agent_store(&msg.from)?;
    let Some(sender) = from_store.load_agent()? else {
        return Err(FapError::Denied(format!("a2a: unknown sender {}", msg.from)));
    };
    let to_store = shared.store.agent_store(&msg.to)?;
    if to_store.load_agent()?.is_none() {
        return Err(FapError::NotFound(format!("a2a: unknown recipient {}", msg.to)));
    }

    verify_envelope(msg, &sender)?;

    // On-chain identity cross-check (grant binding): if the sender's
    // owner has a grant naming this agent, the grant's key must be the
    // registered key. A mismatch means the local record no longer
    // matches the on-chain identity — refuse.
    if let Some(grant) = shared.chain.grant(&sender.owner)? {
        if grant.agent_address == msg.from && grant.public_key != sender.public_key {
            return Err(FapError::Denied(
                "a2a: registered key does not match the on-chain grant key for this agent".into(),
            ));
        }
    }

    // Capability check: a locally revoked agent's messages are refused.
    let capability = from_store.load_capability()?;
    if capability.locally_revoked {
        return Err(FapError::Denied(format!(
            "a2a: sender {} is locally revoked; messages refused",
            msg.from
        )));
    }

    // Replay protection: message ids are unique per recipient inbox.
    let mut inbox = to_store.load_inbox()?;
    if inbox.iter().any(|m| m.message_id == msg.message_id) {
        return Err(FapError::Denied(format!(
            "a2a: replayed message {} refused",
            msg.message_id
        )));
    }
    inbox.push(msg.clone());
    to_store.save_inbox(&inbox)?;

    let detail = serde_json::json!({
        "message_id": msg.message_id, "kind": msg.kind.as_str(),
        "peer": msg.to, "verified": true,
    });
    from_store.audit("message_sent", detail.clone())?;
    let mut recv_detail = detail;
    recv_detail["peer"] = serde_json::json!(msg.from);
    to_store.audit("message_received", recv_detail)?;

    if msg.kind == AgentMessageKind::TaskRequest {
        if let Some(instr) = msg.payload.get("instruction").and_then(|v| v.as_str()) {
            return Ok(DeliveryEffect::CreateTask { instruction: instr.to_string() });
        }
    }
    Ok(DeliveryEffect::None)
}

/// Build and sign a message between two agents of this runtime,
/// without delivering it.
pub fn build_signed(
    shared: &Arc<Shared>,
    from: &str,
    to: &str,
    kind: AgentMessageKind,
    payload: serde_json::Value,
) -> FapResult<AgentMessage> {
    let mut msg = AgentMessage {
        message_id: crate::model::make_id("msg", &format!("{from}:{to}")),
        from: from.to_string(),
        to: to.to_string(),
        kind,
        payload,
        sent_at: crate::model::now_unix(),
        signature: None,
    };
    sign_message(shared, &mut msg)?;
    Ok(msg)
}

/// Build, sign and deliver a message between two agents of this
/// runtime. Returns the delivered (signed) message. Delivery effects
/// (task creation for TaskRequest) are the caller's concern — the
/// commerce engine, the only internal user, never sends TaskRequest;
/// `Runtime::send_message` routes through `Runtime::deliver_message`
/// so the effect is honoured there.
pub async fn send(
    shared: &Arc<Shared>,
    from: &str,
    to: &str,
    kind: AgentMessageKind,
    payload: serde_json::Value,
) -> FapResult<AgentMessage> {
    let msg = build_signed(shared, from, to, kind, payload)?;
    deliver(shared, &msg).await?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::{self, Keystore};

    fn record(ks: &Keystore) -> AgentRecord {
        let pubw = ks.create_key(keystore::ALG_ED25519_DEMO).unwrap();
        AgentRecord {
            agent_id: pubw.address.clone(),
            owner: "fort1owner".into(),
            kind: "generic".into(),
            label: "t".into(),
            algorithm: pubw.algorithm.clone(),
            public_key: pubw.public_key.clone(),
            status: crate::model::AgentStatus::Running,
            created_at: 0,
        }
    }

    fn temp_ks() -> (Keystore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("fap-a2a-test-{}", crate::model::make_id("t", "a2a")));
        (Keystore::open(&dir, "pw".into()).unwrap(), dir)
    }

    #[test]
    fn envelope_sign_verify_and_tamper() {
        let (ks, dir) = temp_ks();
        let alice = record(&ks);
        let mut msg = AgentMessage {
            message_id: "msg-1".into(),
            from: alice.agent_id.clone(),
            to: "fort1bob".into(),
            kind: AgentMessageKind::Info,
            payload: serde_json::json!({"hello": "world"}),
            sent_at: 42,
            signature: None,
        };
        // Unsigned is refused.
        assert!(verify_envelope(&msg, &alice).is_err());
        let signer = ks.unlock(&alice.agent_id).unwrap();
        msg.signature = Some(signer.sign_message(&signing_bytes(&msg)).unwrap());
        verify_envelope(&msg, &alice).unwrap();
        // Tampered payload breaks the signature.
        let mut forged = msg.clone();
        forged.payload = serde_json::json!({"hello": "mars"});
        assert!(verify_envelope(&forged, &alice).is_err());
        // A different agent's record cannot validate Alice's message.
        let mallory = record(&ks);
        let mut impersonated = msg.clone();
        impersonated.from = mallory.agent_id.clone();
        assert!(verify_envelope(&impersonated, &mallory).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
