"""FORTE lexical borrow and dual-level deterministic parallel execution."""
from __future__ import annotations

import copy
import pytest
from fortress.core import make_genesis, create_signed_tx, proposal, Reject
from fortress.crypto import new_wallet
from fortress.forte_contract import compile_contract, CompileError, execute_contract_result
from fortress.dual_parallel import dual_execute, DualShardEngine
from fortress.parallel import execute_transactions, execution_plan
from fortress.sharding import partition

ADDRESS = 'fort1' + 'a' * 40


def test_shared_borrow_reads_and_original_vm_executes():
    source = '''contract Guard {
        state reserve: resource = 100;
        state held: resource = 0;
        invariant (balance(reserve) + balance(held) == 100);
        pub fn transfer(n: u64) -> u64 {
           borrow reserve { require(balance(reserve) >= n); }
           let coin: resource = take reserve(n);
           put coin -> held;
           borrow held { require(balance(held) <= 100); }
           return balance(held);
        }
    }'''
    program = compile_contract(source)
    assert program['version'] == 3
    result = execute_contract_result(program, {'reserve':100,'held':0}, 'transfer', {'n':7},
                                     caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[0] == {'reserve':93,'held':7}
    assert result[2] == 7


def test_exclusive_borrow_state_write():
    program = compile_contract('''contract C {
        state counter: u64 = 0;
        pub fn inc() {
            borrow_mut counter { set counter = counter + 1; }
        }
    }''')
    result = execute_contract_result(program, {'counter':4},'inc',{},
            caller=ADDRESS,owner=ADDRESS,block_height=1)
    assert result[0]['counter'] == 5


@pytest.mark.parametrize('statement', [
    'borrow a { set a = 1; }',
    'borrow a { borrow_mut a { set a = 1; } }',
    'borrow_mut a { borrow a { require(a == 1); } }',
    'borrow missing { require(true); }',
    'borrow a { invoke "' + ADDRESS + '".go(); }',
])
def test_bad_borrows_rejected_at_compile_time(statement):
    with pytest.raises(CompileError):
        compile_contract('contract C { state a: u64 = 0; pub fn go() {' + statement + '} }')


def test_mutable_view_borrow_rejected():
    with pytest.raises(CompileError,match='view'):
        compile_contract('contract C { state a: u64 = 0; pub view fn f() -> u64 {borrow_mut a {return a;}} }')


def test_shared_borrow_rejects_resource_take_and_put():
    for statement in (
        'borrow free { let t: resource = take free(2); put t -> held; }',
        'let t: resource = take free(2); borrow held { put t -> held; }',
        'borrow free { move free -> held (3); }',
    ):
        with pytest.raises(CompileError):
            compile_contract('contract C {state free: resource = 20; state held: resource = 0; pub fn f() {' + statement + '} }')


def fixture(n=12):
    faucet = new_wallet()
    senders = [new_wallet() for _ in range(n)]
    receivers = [new_wallet() for _ in range(n)]
    validators = [new_wallet() for _ in range(4)]
    genesis = make_genesis(faucet['address'],
           [{'algorithm':v['algorithm'], 'public_key':v['public_key']} for v in validators])
    genesis['state']['balances'].update({w['address']:100 for w in senders})
    genesis['state']['balances'][faucet['address']] -= 100*n
    return genesis, senders, receivers


def test_dual_shards_and_parallel_within_shard_match_serial():
    chain,senders,receivers = fixture(24)
    txs = [create_signed_tx(s,r['address'],i+1,1) for i,(s,r) in enumerate(zip(senders,receivers))]
    baseline,_=execute_transactions(chain['state'],txs,block_height=1,backend='serial',workers=1)
    thread,plan=dual_execute(chain['state'],txs,block_height=1,workers=8,shards=4,backend='thread')
    assert thread == baseline
    assert plan['peak_parallel'] == 24
    assert plan['per_shard_parallel_workers'] == [2,2,2,2]
    assert plan['cross_shard_atomic_staged'] >= 0
    with DualShardEngine(shards=4,workers=8,backend='process') as engine:
        process,pp=engine.execute(chain['state'],txs,block_height=1)
        assert process == baseline
        # Reuse the SAME worker processes for another block.
        next_txs=[create_signed_tx(s,r['address'],2,2) for s,r in zip(senders[:8],receivers[:8])]
        second,_=engine.execute(process,next_txs,block_height=2)
        reference,_=execute_transactions(baseline,next_txs,block_height=2,backend='serial')
        assert second==reference
    assert pp['selected_runtime_backend']=='dual-process'


def test_conflict_replay_and_atomic_rollback():
    chain,senders,receivers=fixture(3)
    txs=[create_signed_tx(senders[0], receivers[0]['address'],5,1),
         create_signed_tx(senders[0], receivers[1]['address'],6,2),
         create_signed_tx(senders[1], receivers[0]['address'],4,1),
         create_signed_tx(senders[2], receivers[2]['address'],3,1)]
    serial,_=execute_transactions(chain['state'],txs,block_height=1,backend='serial')
    dual,plan=dual_execute(chain['state'],txs,block_height=1,backend='thread')
    assert dual == serial and plan['wave_count'] >= 2
    before=copy.deepcopy(chain['state'])
    invalid=txs + [create_signed_tx(senders[0],receivers[1]['address'],4,2)]
    with pytest.raises(Reject,match='nonce'):
        dual_execute(chain['state'],invalid,block_height=1)
    assert chain['state']==before


def test_dual_backend_produces_same_block_hash(monkeypatch):
    chain,senders,receivers=fixture(4)
    txs=[create_signed_tx(s,r['address'],8,1) for s,r in zip(senders,receivers)]
    hashes=[]
    for backend in ('serial','dual-thread','dual-process'):
        monkeypatch.setenv('FORTRESS_EXEC_BACKEND',backend)
        monkeypatch.setenv('FORTRESS_EXEC_WORKERS','8')
        p,_=proposal(chain,txs)
        hashes.append(p['hash'])
        actual,plan=execute_transactions(chain['state'],txs,block_height=1,backend=backend,workers=8)
        if backend.startswith('dual-'):
            assert plan['selected_runtime_backend']==backend
            assert 'per_shard_parallel_workers' in plan
    assert len(set(hashes))==1


def test_shard_mapping_is_stable():
    a=ADDRESS
    assert [partition(a,4) for _ in range(10)] == [partition(a,4)] * 10
    assert 0 <= partition(a,4) <= 3


def test_dual_executor_lifecycle_rejects_use_outside_context():
    engine = DualShardEngine()
    with pytest.raises(RuntimeError): engine.execute({},[],block_height=1)
    with engine: pass
    with pytest.raises(RuntimeError):
        with engine: pass


def test_debug_trace_is_opt_in_and_does_not_change_result():
    p=compile_contract('contract C {state n: u64 = 0; pub fn inc() {set n = n + 1;} }')
    trace=[]
    before=execute_contract_result(p, {'n':0}, 'inc', {}, caller=ADDRESS,owner=ADDRESS,block_height=1)
    after=execute_contract_result(p, {'n':0}, 'inc', {}, caller=ADDRESS,owner=ADDRESS,
                                  block_height=1,trace_hook=trace.append)
    assert before==after
    assert len(trace)>0 and [x['step'] for x in trace]==list(range(1,len(trace)+1))
    assert all('opcode' in step and 'storage' not in step for step in trace)


def test_shard_dashboard_validated_api(tmp_path):
    from fortress.network import init
    from fortress.crypto import DEMO
    from fortress.dashboard import Dashboard
    from fortress.storage import load
    home=tmp_path/'devnet';init(home,DEMO,4)
    dash=Dashboard(home/'node0',network_base_port=29000,network_count=4)
    info=dash.api('/api/shards',{})
    assert info['shard_count']==4 and len(info['shards'])==4
    assert sum(s['accounts'] for s in info['shards'])>=1
    assert all(len(s['state_root'])==64 for s in info['shards'])
    assert info['distributed_shard_consensus'] is False
