//! FORTRESS Rust execution experiment. No signature verification, gas, or BFT.
//! Inputs MUST be authenticated and canonicalized by a separate validator.
//! Not plugged into chain consensus until independent differential testing passes.
pub mod forte_vm;
pub mod full_vm;
#[cfg(test)]
mod vm_unit_tests;
use std::collections::HashMap;
use std::thread;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub balance: u128,
    pub nonce: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub accounts: HashMap<String, Account>,
    pub fees: u128,
}

#[derive(Clone, Debug)]
pub struct Transfer {
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid { index: usize, reason: &'static str },
    WorkerPanicked,
}

#[derive(Clone, Debug)]
struct Patch {
    sender: (String, Account),
    recipient: Option<(String, Account)>,
    fee: u128,
}

fn checked_patch(state: &State, tx: &Transfer, index: usize) -> Result<Patch, Error> {
    let fail = |reason| Error::Invalid { index, reason };
    if tx.sender.is_empty() || tx.recipient.is_empty() || tx.fee == 0 {
        return Err(fail("invalid address or fee"));
    }
    let mut source = state.accounts.get(&tx.sender).copied().unwrap_or_default();
    let destination = state.accounts.get(&tx.recipient).copied().unwrap_or_default();
    let next_nonce = source.nonce.checked_add(1).ok_or(fail("nonce overflow"))?;
    if tx.nonce != next_nonce {
        return Err(fail("nonce mismatch"));
    }
    let cost = u128::from(tx.amount).checked_add(u128::from(tx.fee))
        .ok_or(fail("cost overflow"))?;
    if source.balance < cost { return Err(fail("insufficient balance")); }
    source.nonce = next_nonce;
    if tx.sender == tx.recipient {
        source.balance = source.balance.checked_sub(u128::from(tx.fee))
            .ok_or(fail("insufficient balance"))?;
        return Ok(Patch {
            sender: (tx.sender.clone(), source), recipient: None, fee: u128::from(tx.fee),
        });
    }
    source.balance = source.balance.checked_sub(cost).ok_or(fail("balance underflow"))?;
    let mut dest = destination;
    dest.balance = dest.balance.checked_add(u128::from(tx.amount))
        .ok_or(fail("recipient overflow"))?;
    Ok(Patch {
        sender: (tx.sender.clone(), source),
        recipient: Some((tx.recipient.clone(), dest)), fee: u128::from(tx.fee),
    })
}

fn merge(state: &mut State, patch: Patch) -> Result<(), Error> {
    state.fees = state.fees.checked_add(patch.fee)
        .ok_or(Error::Invalid { index: 0, reason: "fee pool overflow" })?;
    state.accounts.insert(patch.sender.0, patch.sender.1);
    if let Some((address, account)) = patch.recipient {
        state.accounts.insert(address, account);
    }
    Ok(())
}

pub fn execute_serial(initial: &State, txs: &[Transfer]) -> Result<State, Error> {
    let mut state = initial.clone();
    for (index, tx) in txs.iter().enumerate() {
        let patch = checked_patch(&state, tx, index)?;
        merge(&mut state, patch)?;
    }
    Ok(state)
}

/// Deterministic dependency waves: a later transaction can never overtake a
/// prior transaction that touches the same sender or recipient account.
pub fn plan(txs: &[Transfer]) -> Vec<Vec<usize>> {
    let mut last: HashMap<&str, usize> = HashMap::new();
    let mut waves: Vec<Vec<usize>> = Vec::new();
    for (index, tx) in txs.iter().enumerate() {
        let from = last.get(tx.sender.as_str()).copied();
        let to = last.get(tx.recipient.as_str()).copied();
        let wave = match (from, to) {
            (None, None) => 0,
            (Some(a), None) | (None, Some(a)) => a + 1,
            (Some(a), Some(b)) => a.max(b) + 1,
        };
        last.insert(&tx.sender, wave);
        last.insert(&tx.recipient, wave);
        if waves.len() == wave { waves.push(Vec::new()); }
        waves[wave].push(index);
    }
    waves
}

/// Wave-level parallelism using bounded OS threads, deterministic merge order.
/// Every wave shares an immutable state view, and only non-overlapping accounts
/// may execute together. All writes are staged before a new State is returned.
pub fn execute_parallel(initial: &State, txs: &[Transfer], workers: usize) -> Result<State, Error> {
    if workers == 0 || workers > 64 {
        return Err(Error::Invalid { index: 0, reason: "workers out of range" });
    }
    let mut state = initial.clone();
    for wave in plan(txs) {
        let group_size = (wave.len() + workers - 1) / workers;
        if group_size == 0 { continue; }
        let batches = thread::scope(|scope| {
            let handles: Vec<_> = wave.chunks(group_size).map(|slice| {
                let reference = &state;
                scope.spawn(move || -> Result<Vec<(usize, Patch)>, Error> {
                    slice.iter().map(|&idx| {
                        checked_patch(reference, &txs[idx], idx).map(|patch| (idx, patch))
                    }).collect()
                })
            }).collect();
            handles.into_iter().map(|handle| {
                handle.join().map_err(|_| Error::WorkerPanicked)?
            }).collect::<Result<Vec<_>, Error>>()
        })?;
        let mut patches = Vec::with_capacity(wave.len());
        for batch in batches { patches.extend(batch); }
        patches.sort_by_key(|(index, _)| *index);
        for (_, patch) in patches { merge(&mut state, patch)?; }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(n: usize) -> (State, Vec<Transfer>) {
        let mut state = State::default();
        let mut txs = Vec::new();
        for i in 0..n {
            let sender = format!("a{i}"); let recipient = format!("b{i}");
            state.accounts.insert(sender.clone(), Account { balance: 100, nonce: 0 });
            txs.push(Transfer { sender, recipient, amount: 5, fee: 1, nonce: 1 });
        }
        (state, txs)
    }
    #[test]
    fn independent_matches_serial() {
        let (state, txs) = fixture(300);
        assert_eq!(execute_serial(&state, &txs).unwrap(), execute_parallel(&state, &txs, 4).unwrap());
        assert_eq!(plan(&txs).len(), 1);
    }
    #[test]
    fn conflicting_matches_serial() {
        let (state, mut txs) = fixture(5);
        txs.push(Transfer { sender: "a0".into(), recipient: "b1".into(), amount: 9, fee: 1, nonce: 2 });
        assert_eq!(execute_serial(&state, &txs).unwrap(), execute_parallel(&state, &txs, 3).unwrap());
        assert_eq!(plan(&txs).len(), 2);
    }
    #[test]
    fn rejecting_invalid_input_is_atomic() {
        let (state, mut txs) = fixture(5);
        txs.push(Transfer { sender: "a0".into(), recipient: "b1".into(), amount: 9000, fee: 1, nonce: 2 });
        assert!(execute_parallel(&state, &txs, 4).is_err());
        assert_eq!(state.accounts["a0"].balance, 100);
    }
    #[test]
    fn self_send_fees_only() {
        let (state, _) = fixture(1);
        let tx = Transfer { sender: "a0".into(), recipient: "a0".into(), amount: 9, fee: 1, nonce: 1 };
        let after = execute_parallel(&state, &[tx], 4).unwrap();
        assert_eq!(after.accounts["a0"].balance, 99);
        assert_eq!(after.accounts["a0"].nonce, 1);
        assert_eq!(after.fees, 1);
    }
    #[test]
    fn empty_batch_and_worker_guard() {
        let (state, _) = fixture(2);
        assert_eq!(execute_parallel(&state, &[], 2).unwrap(), state);
        assert!(execute_parallel(&state, &[], 0).is_err());
    }
}
