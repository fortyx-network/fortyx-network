//! Native, deterministic FORTE *subset* VM (straight-line u64 and linear resources).
//! NOT a replacement for the Python consensus VM. No external calls, branching,
//! signature checking, events, or general contract storage yet. Cargo builds must
//! pass on a Rust-equipped machine before considering opt-in differential testing.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Push(u64),
    Add,
    Sub,
    Balance(String),
    Take { from: String, ticket: String },
    Put { ticket: String, to: String },
    Return,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmError {
    Invalid(&'static str),
    OutOfGas,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmResult {
    pub storage: BTreeMap<String, u64>,
    pub gas_used: u64,
    pub returned: Option<u64>,
}

/// Straight-line linearity check. No handle can escape, be copied, or be spent twice.
pub fn verify(ops: &[Op]) -> Result<(), VmError> {
    if ops.is_empty() || ops.len() > 512 {
        return Err(VmError::Invalid("invalid instruction count"));
    }
    let mut stack: usize = 0;
    let mut live = BTreeSet::<String>::new();
    let mut used = BTreeSet::<String>::new();
    let mut returned = false;
    for (index, op) in ops.iter().enumerate() {
        if returned { return Err(VmError::Invalid("unreachable instruction")); }
        match op {
            Op::Push(_) | Op::Balance(_) => stack += 1,
            Op::Add | Op::Sub => {
                if stack < 2 { return Err(VmError::Invalid("stack underflow")); }
                stack -= 1;
            },
            Op::Take { from, ticket } => {
                if from.is_empty() || ticket.is_empty() || !used.insert(ticket.clone()) {
                    return Err(VmError::Invalid("reused or invalid linear name"));
                }
                if stack == 0 { return Err(VmError::Invalid("take quantity missing")); }
                stack -= 1;
                live.insert(ticket.clone());
            },
            Op::Put { ticket, to } => {
                if to.is_empty() || !live.remove(ticket) {
                    return Err(VmError::Invalid("resource used twice or not owned"));
                }
            },
            Op::Return => {
                if stack != 1 || !live.is_empty() || index+1 != ops.len() {
                    return Err(VmError::Invalid("unbalanced return or escaping resource"));
                }
                stack -= 1;
                returned = true;
            },
        }
        if stack > 64 { return Err(VmError::Invalid("stack limit")); }
    }
    if !live.is_empty() || stack != 0 { return Err(VmError::Invalid("unconsumed state")); }
    Ok(())
}

pub fn execute(storage: &BTreeMap<String, u64>, ops: &[Op], gas_limit: u64)
    -> Result<VmResult, VmError>
{
    verify(ops)?;
    if gas_limit == 0 || gas_limit > 2048 {
        return Err(VmError::Invalid("invalid gas limit"));
    }
    let before: u128 = storage.values().map(|&v| u128::from(v)).sum();
    let mut staged = storage.clone();
    let mut stack = Vec::<u64>::new();
    let mut ticket_values = BTreeMap::<String, u64>::new();
    let mut returned = None;
    let mut gas = 0;
    for op in ops {
        gas += 1;
        if gas > gas_limit { return Err(VmError::OutOfGas); }
        match op {
            Op::Push(n) => stack.push(*n),
            Op::Balance(k) => stack.push(*staged.get(k).ok_or(VmError::Invalid("unknown resource"))?),
            Op::Add | Op::Sub => {
                let b = stack.pop().ok_or(VmError::Invalid("stack underflow"))?;
                let a = stack.pop().ok_or(VmError::Invalid("stack underflow"))?;
                stack.push(match op {
                    Op::Add => a.checked_add(b),
                    _ => a.checked_sub(b),
                }.ok_or(VmError::Invalid("checked arithmetic failed"))?);
            },
            Op::Take { from, ticket } => {
                let amount = stack.pop().ok_or(VmError::Invalid("take missing quantity"))?;
                let value = staged.get_mut(from).ok_or(VmError::Invalid("unknown source"))?;
                *value = value.checked_sub(amount).ok_or(VmError::Invalid("resource underflow"))?;
                if ticket_values.insert(ticket.clone(), amount).is_some() {
                    return Err(VmError::Invalid("resource copied"));
                }
            },
            Op::Put { ticket, to } => {
                let amount = ticket_values.remove(ticket).ok_or(VmError::Invalid("resource already used"))?;
                let value = staged.get_mut(to).ok_or(VmError::Invalid("unknown destination"))?;
                *value = value.checked_add(amount).ok_or(VmError::Invalid("resource overflow"))?;
            },
            Op::Return => { returned = stack.pop(); },
        }
    }
    if !ticket_values.is_empty() { return Err(VmError::Invalid("resource leaked")); }
    let after: u128 = staged.values().map(|&v| u128::from(v)).sum();
    if before != after { return Err(VmError::Invalid("resource supply mismatch")); }
    Ok(VmResult { storage: staged, gas_used: gas, returned })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> BTreeMap<String,u64> {
        BTreeMap::from([("free".into(),100), ("escrow".into(),0)])
    }
    fn program(amount: u64) -> Vec<Op> {
        vec![Op::Push(amount),
             Op::Take {from:"free".into(),ticket:"asset".into()},
             Op::Put {ticket:"asset".into(),to:"escrow".into()},
             Op::Balance("escrow".into()), Op::Return]
    }
    #[test]
    fn lock_asset_and_return_result() {
        let original = fixture();
        let out = execute(&original, &program(7), 100).unwrap();
        assert_eq!(out.storage["free"],93);
        assert_eq!(out.storage["escrow"],7);
        assert_eq!(out.returned,Some(7));
        assert_eq!(original["escrow"],0);
    }
    #[test]
    fn double_spend_is_rejected_before_execution() {
        let mut ops=program(7);
        ops.insert(3, Op::Put {ticket:"asset".into(),to:"escrow".into()});
        assert!(verify(&ops).is_err());
    }
    #[test]
    fn leak_is_rejected() {
        let ops=vec![Op::Push(3), Op::Take {from:"free".into(), ticket:"h".into()}];
        assert!(verify(&ops).is_err());
    }
    #[test]
    fn gas_and_funds_are_atomic() {
        let initial=fixture();
        assert_eq!(execute(&initial, &program(2), 2),Err(VmError::OutOfGas));
        assert!(execute(&initial, &program(101), 100).is_err());
        assert_eq!(initial["free"],100);
    }
    #[test]
    fn gas_exact_and_one_short() {
        let original = fixture();
        // program() has exactly 5 ops.
        let out = execute(&original, &program(3), 5).unwrap();
        assert_eq!(out.gas_used, 5);
        assert_eq!(execute(&original, &program(3), 4), Err(VmError::OutOfGas));
        assert!(execute(&original, &program(3), 0).is_err());
        assert!(execute(&original, &program(3), 2049).is_err());
    }
    #[test]
    fn add_overflow_and_sub_underflow_fault() {
        let original = fixture();
        let over = vec![Op::Push(u64::MAX), Op::Push(1), Op::Add, Op::Return];
        assert!(execute(&original, &over, 100).is_err());
        let under = vec![Op::Push(0), Op::Push(1), Op::Sub, Op::Return];
        assert!(execute(&original, &under, 100).is_err());
        let edge = vec![Op::Push(u64::MAX), Op::Push(u64::MAX), Op::Sub, Op::Return];
        assert_eq!(execute(&original, &edge, 100).unwrap().returned, Some(0));
    }
    #[test]
    fn unknown_accounts_fault() {
        let original = fixture();
        let bal = vec![Op::Balance("ghost".into()), Op::Return];
        assert!(execute(&original, &bal, 100).is_err());
        let take = vec![Op::Push(1), Op::Take { from: "ghost".into(), ticket: "t".into() },
                        Op::Put { ticket: "t".into(), to: "escrow".into() },
                        Op::Push(0), Op::Return];
        assert!(execute(&original, &take, 100).is_err());
        let put = vec![Op::Push(1), Op::Take { from: "free".into(), ticket: "t".into() },
                       Op::Put { ticket: "t".into(), to: "ghost".into() },
                       Op::Push(0), Op::Return];
        assert!(execute(&original, &put, 100).is_err());
    }
    #[test]
    fn verifier_rejects_bad_programs() {
        assert!(verify(&[]).is_err());
        assert!(verify(&vec![Op::Push(1); 513]).is_err());
        // Return with two stack items is unbalanced.
        assert!(verify(&[Op::Push(1), Op::Push(2), Op::Return]).is_err());
        // Instructions after Return are unreachable.
        assert!(verify(&[Op::Push(1), Op::Return, Op::Push(2)]).is_err());
        // Add with a shallow stack underflows at verify time.
        assert!(verify(&[Op::Push(1), Op::Add, Op::Return]).is_err());
    }
    #[test]
    fn deterministic_ref_vectors() {
        let original=fixture();
        for amount in [0,1,2,7,10,100] {
            let first=execute(&original,&program(amount),100).unwrap();
            let second=execute(&original,&program(amount),100).unwrap();
            assert_eq!(first,second);
            assert_eq!(first.returned,Some(amount));
            assert_eq!(first.storage["free"],100-amount);
        }
    }
}
