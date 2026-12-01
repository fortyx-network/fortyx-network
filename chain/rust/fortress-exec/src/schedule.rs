//! Deterministic wave decomposition: a direct port of
//! `parallel_exec.build_schedule` — longest-path levelling of the
//! dependency DAG induced by the access sets. Pure function of the access
//! sets, hence of (txs, pre-state): every node derives the identical
//! schedule. Indices within a wave are ascending.

use crate::analyze::{AccessSet, Key};
use std::collections::{BTreeSet, HashMap};

/// `parallel_exec._keys_overlap`: exact match, or a whole-record
/// ("@all") contract key overlaps every key of the same contract record.
fn keys_overlap(x: &Key, y: &Key) -> bool {
    if x == y {
        return true;
    }
    if x.is_contracts() && y.is_contracts() && x.addr_component() == y.addr_component() {
        return x.is_all() || y.is_all();
    }
    false
}

fn sets_overlap(xs: &BTreeSet<Key>, ys: &BTreeSet<Key>) -> bool {
    xs.iter().any(|x| ys.iter().any(|y| keys_overlap(x, y)))
}

fn has_all_key(keys: &BTreeSet<Key>) -> bool {
    keys.iter().any(|k| k.is_all())
}

/// `parallel_exec.build_schedule`.
pub fn build_schedule(access: &[AccessSet]) -> Vec<Vec<usize>> {
    // prepared[i] = (conflict reads, conflict writes, touches an "@all" key)
    let mut prepared: Vec<(BTreeSet<Key>, BTreeSet<Key>, bool)> = Vec::with_capacity(access.len());
    for acc in access {
        let (cr, cw) = acc.conflict_keys();
        let mut union = cr.clone();
        union.extend(cw.iter().cloned());
        let has_all = has_all_key(&union);
        prepared.push((cr, cw, has_all));
    }

    let mut by_write: HashMap<Key, Vec<usize>> = HashMap::new();
    let mut by_read: HashMap<Key, Vec<usize>> = HashMap::new();
    let mut contract_touch: HashMap<String, Vec<usize>> = HashMap::new();
    let mut contract_all: HashMap<String, Vec<usize>> = HashMap::new();
    let mut contract_all_write: HashMap<String, Vec<usize>> = HashMap::new();
    let mut levels: Vec<usize> = Vec::with_capacity(access.len());
    let mut last_barrier: Option<usize> = None;
    let mut max_level: i64 = -1;

    for (i, acc) in access.iter().enumerate() {
        let (cr, cw, has_all) = &prepared[i];
        if acc.barrier {
            let level = if max_level >= 0 { (max_level + 1) as usize } else { 0 };
            levels.push(level);
            max_level = max_level.max(level as i64);
            last_barrier = Some(i);
            continue;
        }
        let mut candidates: BTreeSet<usize> = BTreeSet::new();
        for k in cw {
            if let Some(v) = by_write.get(k) {
                candidates.extend(v.iter().copied());
            }
            if let Some(v) = by_read.get(k) {
                candidates.extend(v.iter().copied());
            }
        }
        for k in cr {
            if let Some(v) = by_write.get(k) {
                candidates.extend(v.iter().copied());
            }
        }
        let touched_addrs: BTreeSet<&str> = cr
            .iter()
            .chain(cw.iter())
            .filter(|k| k.is_contracts())
            .filter_map(|k| k.addr_component())
            .collect();
        for addr in &touched_addrs {
            let addr = *addr;
            let any_all = cr
                .iter()
                .chain(cw.iter())
                .any(|k| k.addr_component() == Some(addr) && k.is_all());
            if any_all {
                if let Some(v) = contract_touch.get(addr) {
                    candidates.extend(v.iter().copied());
                }
            }
            if cw.iter().any(|k| k.addr_component() == Some(addr)) {
                if let Some(v) = contract_all.get(addr) {
                    candidates.extend(v.iter().copied());
                }
            }
            if cr.iter().any(|k| k.addr_component() == Some(addr)) {
                if let Some(v) = contract_all_write.get(addr) {
                    candidates.extend(v.iter().copied());
                }
            }
        }
        if let Some(lb) = last_barrier {
            candidates.insert(lb);
        }
        let mut union_i = cr.clone();
        union_i.extend(cw.iter().cloned());
        let mut level = 0usize;
        for j in candidates {
            let (jr, jw, j_all) = &prepared[j];
            if access[j].barrier {
                level = level.max(levels[j] + 1);
                continue;
            }
            let hit = if !(*j_all || *has_all) {
                jw.intersection(&union_i).next().is_some()
                    || jr.intersection(cw).next().is_some()
            } else {
                sets_overlap(jw, &union_i) || sets_overlap(jr, cw)
            };
            if hit {
                level = level.max(levels[j] + 1);
            }
        }
        levels.push(level);
        max_level = max_level.max(level as i64);
        for k in cw {
            by_write.entry(k.clone()).or_default().push(i);
        }
        for k in cr {
            by_read.entry(k.clone()).or_default().push(i);
        }
        for addr in &touched_addrs {
            contract_touch.entry(addr.to_string()).or_default().push(i);
            let any_all = cr
                .iter()
                .chain(cw.iter())
                .any(|k| k.addr_component() == Some(*addr) && k.is_all());
            if any_all {
                contract_all.entry(addr.to_string()).or_default().push(i);
            }
            let any_all_write = cw
                .iter()
                .any(|k| k.addr_component() == Some(*addr) && k.is_all());
            if any_all_write {
                contract_all_write
                    .entry(addr.to_string())
                    .or_default()
                    .push(i);
            }
        }
    }

    let mut waves: Vec<Vec<usize>> = Vec::new();
    for (i, level) in levels.iter().enumerate() {
        while waves.len() <= *level {
            waves.push(Vec::new());
        }
        waves[*level].push(i);
    }
    waves
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::AccessSet;
    use std::collections::BTreeSet;

    fn acc(reads: &[Key], writes: &[Key]) -> AccessSet {
        AccessSet {
            reads: reads.iter().cloned().collect::<BTreeSet<_>>(),
            writes: writes.iter().cloned().collect::<BTreeSet<_>>(),
            barrier: false,
            reason: String::new(),
        }
    }

    fn bal(addr: &str) -> Key {
        Key::Account("balances", addr.to_string())
    }

    #[test]
    fn independent_then_dependent() {
        // tx0, tx1 independent; tx2 depends on both (writes what they read/write).
        let a = acc(&[bal("a")], &[bal("a")]);
        let b = acc(&[bal("b")], &[bal("b")]);
        let c = acc(&[bal("a"), bal("b")], &[bal("a")]);
        let waves = build_schedule(&[a, b, c]);
        assert_eq!(waves, vec![vec![0, 1], vec![2]]);
    }

    #[test]
    fn barrier_is_alone_and_orders_neighbours() {
        let a = acc(&[bal("a")], &[bal("a")]);
        let bar = AccessSet::barrier("test");
        let b = acc(&[bal("b")], &[bal("b")]);
        let waves = build_schedule(&[a, bar, b]);
        assert_eq!(waves, vec![vec![0], vec![1], vec![2]]);
    }

    #[test]
    fn same_account_chain_serializes() {
        let mk = || acc(&[bal("a")], &[bal("a")]);
        let waves = build_schedule(&[mk(), mk(), mk()]);
        assert_eq!(waves, vec![vec![0], vec![1], vec![2]]);
    }
}
