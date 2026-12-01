use fortress_engine::{Account, State, Transfer, execute_parallel, execute_serial};
use std::time::Instant;

fn main() {
    let n = std::env::args().nth(1).and_then(|x| x.parse::<usize>().ok()).unwrap_or(10_000).min(100_000);
    let workers = std::env::args().nth(2).and_then(|x| x.parse::<usize>().ok()).unwrap_or(4);
    let mut genesis = State::default();
    let mut txs = Vec::new();
    for i in 0..n {
        let sender = format!("a{i}"); let recipient = format!("b{i}");
        genesis.accounts.insert(sender.clone(), Account { balance: 100, nonce: 0 });
        txs.push(Transfer { sender, recipient, amount: 10, fee: 1, nonce: 1 });
    }
    let now = Instant::now();
    let reference = execute_serial(&genesis, &txs).expect("serial execution");
    let serial = now.elapsed().as_secs_f64();
    let now = Instant::now();
    let concurrent = execute_parallel(&genesis, &txs, workers).expect("parallel execution");
    let parallel = now.elapsed().as_secs_f64();
    assert_eq!(reference, concurrent, "state divergence");
    println!("standalone PREVERIFIED transactions={} workers={} serial_ms={:.2} parallel_ms={:.2} execution_only_tps={:.1}",
       n, workers, serial * 1000.0, parallel * 1000.0, n as f64 / parallel);
    println!("NOT chain TPS: excludes signature verification, FORTE, BFT, I/O, P2P, ZK, state DB");
}
