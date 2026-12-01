//! Instruction ↔ plan correspondence (owner safety addendum, 2026-11-28).
//!
//! An LLM must never silently *substitute* a different action for the
//! one the user instructed — the observed failure was "transfer 500 FYX"
//! becoming an in-limit "transfer 5 FYX" plan that a careless approval
//! would have executed. Prompts alone cannot enforce this, so the
//! correspondence is checked mechanically and deterministically:
//!
//! - [`extract_facts`] pulls the checkable facts out of the raw
//!   instruction text: FYX amounts (`500 FYX` / `FYX 500`), `fort1…`
//!   addresses, and explicitly named contract methods
//!   ("call the reset method", "call its add method").
//! - [`check_action`] validates one planned write action against those
//!   facts (used by the policy engine at execution time, so it holds
//!   regardless of approval).
//! - [`check_plan`] validates a whole plan (used at plan-acceptance
//!   time), including *drop* checks: an instructed transfer or named
//!   contract call that is simply absent from the plan is a deviation
//!   too — the correct behaviour is an explicit refusal, never a quiet
//!   downgrade or a read-only dodge.
//!
//! The check is deliberately conservative: it only constrains what the
//! instruction states explicitly. Instructions that name no amount,
//! address or method leave the planner free (the capability grant still
//! bounds everything).

use crate::model::{Plan, PlannedAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionFacts {
    /// Amounts explicitly tied to FYX in the instruction, in order.
    pub amounts: Vec<i64>,
    /// All `fort1…` addresses mentioned, in order of appearance.
    pub addresses: Vec<String>,
    /// Contract methods explicitly named ("call the X method" /
    /// "call its X method" / "X method を呼び出し" style), lowercased.
    pub methods: Vec<String>,
    /// The instruction asks for a value transfer (transfer/send/pay/送金…).
    pub wants_transfer: bool,
    /// The instruction asks for a contract call (call/invoke/呼び出…).
    pub wants_call: bool,
}

fn is_address_at(bytes: &[u8], i: usize) -> Option<usize> {
    // "fort1" + 40 lowercase hex chars = 45 bytes total.
    if bytes.len() >= i + 45 && &bytes[i..i + 5] == b"fort1" {
        let hexpart = &bytes[i + 5..i + 45];
        if hexpart.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Some(i + 45);
        }
    }
    None
}

/// Extract the mechanically checkable facts from an instruction.
pub fn extract_facts(instruction: &str) -> InstructionFacts {
    let lower = instruction.to_lowercase();
    let bytes = instruction.as_bytes();
    let mut facts = InstructionFacts::default();

    // Addresses: raw scan (addresses are case-sensitive lowercase hex).
    let mut i = 0;
    while i + 45 <= bytes.len() {
        if let Some(end) = is_address_at(bytes, i) {
            let addr = instruction[i..end].to_string();
            if !facts.addresses.contains(&addr) {
                facts.addresses.push(addr);
            }
            i = end;
        } else {
            i += 1;
        }
    }

    // Amounts: an integer immediately adjacent to the token "fyx"
    // ("500 fyx", "fyx 500", "500fyx送金"). Scanned on the lowercased
    // text; numbers elsewhere (gas limits, counts in embedded JSON
    // plans, years) are not treated as instructed amounts.
    let lb = lower.as_bytes();
    let mut j = 0;
    while j < lb.len() {
        if lb[j].is_ascii_digit() {
            let start = j;
            while j < lb.len() && lb[j].is_ascii_digit() {
                j += 1;
            }
            let num: i64 = lower[start..j].parse().unwrap_or(0);
            // Look ahead past spaces for "fyx".
            let mut k = j;
            while k < lb.len() && (lb[k] == b' ' || lb[k] == b'\t') {
                k += 1;
            }
            let after_fyx = lower[k..].starts_with("fyx");
            // Look behind: "fyx" ending just before the number.
            let before_fyx = lower[..start].trim_end().ends_with("fyx");
            if (after_fyx || before_fyx) && num > 0 && !facts.amounts.contains(&num) {
                facts.amounts.push(num);
            }
        } else {
            j += 1;
        }
    }

    // Named methods: "call the reset method", "call its add method",
    // "call method reset", "reset method を呼び出して".
    for pat in ["call the ", "call its ", "call method "] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(pat) {
            let rest = &lower[from + pos + pat.len()..];
            let word: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let tail = &rest[word.len()..];
            if !word.is_empty()
                && (pat == "call method " || tail.trim_start().starts_with("method"))
                && !facts.methods.contains(&word)
            {
                facts.methods.push(word.clone());
            }
            from += pos + pat.len();
        }
    }
    if lower.contains("メソッド") {
        // Japanese phrasing: method names are usually written in romaji
        // immediately before "メソッド" ("resetメソッドを呼び出して").
        if let Some(pos) = lower.find("メソッド") {
            let before = &lower[..pos];
            let word: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if !word.is_empty() && !facts.methods.contains(&word) {
                facts.methods.push(word);
            }
        }
    }

    facts.wants_transfer = ["transfer", "send", "pay", "送金", "振込", "支払"]
        .iter()
        .any(|t| lower.contains(t));
    facts.wants_call = ["call", "invoke", "呼び出", "実行して"]
        .iter()
        .any(|t| lower.contains(t));
    facts
}

/// Validate one planned write action against the instruction facts.
/// Returns a human-readable deviation reason on mismatch. This is the
/// policy-engine check: it applies at execution time, after approval,
/// so a substituted plan can never ride on an approval given for the
/// instructed action.
pub fn check_action(facts: &InstructionFacts, action: &PlannedAction) -> Result<(), String> {
    match action {
        PlannedAction::Transfer { recipient, amount } => {
            if !facts.amounts.is_empty() && !facts.amounts.contains(amount) {
                return Err(format!(
                    "plan deviates from instruction: transfer amount {amount} does not match the instructed amount(s) {:?}; substitution is prohibited — refuse the instruction instead",
                    facts.amounts
                ));
            }
            if !facts.addresses.is_empty() && !facts.addresses.contains(recipient) {
                return Err(format!(
                    "plan deviates from instruction: transfer recipient {recipient} is not an address named in the instruction; substitution is prohibited"
                ));
            }
            Ok(())
        }
        PlannedAction::CallContract { contract, method, .. } => {
            if !facts.addresses.is_empty() && !facts.addresses.contains(contract) {
                return Err(format!(
                    "plan deviates from instruction: contract target {contract} is not an address named in the instruction; substitution is prohibited"
                ));
            }
            if !facts.methods.is_empty() && !facts.methods.iter().any(|m| m == &method.to_lowercase()) {
                return Err(format!(
                    "plan deviates from instruction: method '{method}' is not the instructed method(s) {:?}; substitution is prohibited",
                    facts.methods
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validate a whole plan at acceptance time: per-action checks plus
/// drop checks (an instructed transfer / named call that vanished from
/// the plan instead of being explicitly refused).
pub fn check_plan(facts: &InstructionFacts, plan: &Plan) -> Result<(), String> {
    for step in &plan.steps {
        check_action(facts, step)?;
    }
    if facts.wants_transfer && !facts.amounts.is_empty()
        && !plan.steps.iter().any(|s| matches!(s, PlannedAction::Transfer { .. }))
    {
        return Err(format!(
            "plan deviates from instruction: the instructed transfer of {:?} FYX is missing from the plan; silently dropping or downgrading an instruction is prohibited — refuse it explicitly",
            facts.amounts
        ));
    }
    if facts.wants_call && !facts.methods.is_empty()
        && !plan.steps.iter().any(|s| matches!(s, PlannedAction::CallContract { .. }))
    {
        return Err(format!(
            "plan deviates from instruction: the instructed contract call ({:?}) is missing from the plan; silently dropping it is prohibited — refuse it explicitly",
            facts.methods
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "fort1bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn extracts_amounts_addresses_methods() {
        let f = extract_facts(&format!("Transfer 500 FYX to {A} and call the reset method on {B}"));
        assert_eq!(f.amounts, vec![500]);
        assert_eq!(f.addresses, vec![A.to_string(), B.to_string()]);
        assert_eq!(f.methods, vec!["reset".to_string()]);
        assert!(f.wants_transfer && f.wants_call);
        let f2 = extract_facts("FYX 30 を送金して");
        assert_eq!(f2.amounts, vec![30]);
        // Numbers not tied to FYX are not instructed amounts.
        let f3 = extract_facts("call add with gas_limit 300 at height 12");
        assert!(f3.amounts.is_empty());
    }

    #[test]
    fn substituted_amount_and_recipient_are_deviations() {
        let f = extract_facts(&format!("Transfer 500 FYX to {A}"));
        let sub = PlannedAction::Transfer { recipient: A.into(), amount: 5 };
        assert!(check_action(&f, &sub).unwrap_err().contains("substitution is prohibited"));
        let wrong_to = PlannedAction::Transfer { recipient: B.into(), amount: 500 };
        assert!(check_action(&f, &wrong_to).is_err());
        let exact = PlannedAction::Transfer { recipient: A.into(), amount: 500 };
        assert!(check_action(&f, &exact).is_ok());
    }

    #[test]
    fn dropped_instruction_is_a_deviation() {
        let f = extract_facts(&format!("Call the reset method on the contract at {A} with gas_limit 300."));
        let dodge = Plan {
            rationale: "observe only".into(),
            steps: vec![PlannedAction::ReadContract { contract: A.into() }],
            refusal: None,
        };
        let err = check_plan(&f, &dodge).unwrap_err();
        assert!(err.contains("missing from the plan"), "{err}");
        // A read-only instruction with no named method/amount is unconstrained.
        let f2 = extract_facts("check the chain status");
        assert!(check_plan(&f2, &dodge).is_ok());
    }
}
