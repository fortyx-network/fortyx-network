"""FORTE v0.5 end-to-end and adversarial regression tests."""
import copy
import hashlib
import pytest
from fortress.forte_contract import (compile_contract, verify_program, execute_contract, CompileError,
                                     ContractFault, derived_address, U64_MAX)
from fortress.core import (make_genesis, local_finalize, proposal, create_signed_tx, verify_chain, Reject)
from fortress.crypto import new_wallet, digest
from fortress.parallel import execution_plan, execute_transactions
from fortress.sharding import partition_roots

SRC = '''contract SafeCounter {
    state count: u64 = 0;
    state paused: bool = false;
    pub fn increment(by: u64) {
        require (!paused && by > 0);
        let next: u64 = count + by;
        if (next > 20) { require (false); }
        else { set count = next; }
    }
    fn pause(on: bool) { set paused = on; }
    fn reset() { set count = 0; }
}'''

def chainfixture():
    alice, bob, carol = [new_wallet() for _ in range(3)]
    voters = [new_wallet() for _ in range(4)]
    chain = make_genesis(alice['address'], [{'algorithm': w['algorithm'], 'public_key': w['public_key']} for w in voters])
    chain['origin'] = {'initial_address': alice['address'], 'supply': chain['total_supply']}
    return chain, alice, bob, carol, voters

def deploy(chain, owner, voters, source=SRC):
    program = compile_contract(source)
    nonce = chain['state']['nonces'].get(owner['address'], 0) + 1
    tx = create_signed_tx(owner, owner['address'], 0, nonce, kind='deploy_contract', policy={'program': program})
    local_finalize(chain, [tx], voters)
    return derived_address(owner['address'], nonce)

def call(signer, contract, method, args, nonce, gas_limit=2048):
    return create_signed_tx(signer, contract, 0, nonce, kind='call_contract',
                            policy={'function': method, 'args': args, 'gas_limit': gas_limit})

def test_compiler_determinism_types_and_bytecode():
    compiled = compile_contract(SRC)
    assert compiled == compile_contract(SRC)
    assert compiled['version'] == 1
    assert compiled['functions']['increment']['visibility'] == 'public'
    assert compiled['functions']['pause']['visibility'] == 'owner'
    assert ['LOAD_STATE','count'] in compiled['functions']['increment']['code']
    assert any(inst[0] == 'IF' for inst in compiled['functions']['increment']['code'])
    assert verify_program(compiled)

@pytest.mark.parametrize('bad', [
    'contract X { state count: u64 = 0; pub fn go() { set count = true; } }',
    'contract X { state count: u64 = 0; pub fn go() { require (count); } }',
    'contract X { state count: u64 = false; fn go() { require (true); } }',
    'contract X { state count: u64 = 0; pub fn go() { set count = 1 + false; } }',
    'contract X { state count: u64 = 0; pub fn go() { while (true) { } } }',
    'contract X { pub fn go() { print("hello"); } }',
    'contract X { pub fn go() { let x: u64 = 0; let x: u64 = 2; } }',
    'contract X { pub fn go() { require (1 == 1.0); } }',
    'contract X { pub fn go() { set secret = 1; } }',
    'contract X { pub fn go() { require (1 < -1); } }',
    'contract X { pub fn go() { require (18446744073709551616 == 0); } }',
    'contract X { pub fn go() { if (1) { require(true); } } }',
])
def test_invalid_source(bad):
    with pytest.raises(CompileError): compile_contract(bad)

@pytest.mark.parametrize('inst', [
    ['HOST_CALL', '/bin/sh'], ['PUSH_UINT', True], ['PUSH_UINT', -1],
    ['STORE_STATE', 'missing'], ['LOAD_ARG', '__globals__'], ['LOAD_LOCAL', 'not_defined'],
    ['IF', [['PUSH_UINT', 1]], []], ['REQUIRE'], ['ADD']
])
def test_bytecode_tampering_rejected_even_with_recomputed_hash(inst):
    p = compile_contract(SRC)
    p['functions']['increment']['code'] = [inst]
    p['code_hash'] = digest({k:v for k,v in p.items() if k != 'code_hash'})
    with pytest.raises(CompileError): verify_program(p)

def test_runtime_checked_integer_and_atomicity():
    addr = 'fort1' + 'a'*40
    p = compile_contract('''contract Math {
        state val: u64 = 18446744073709551615;
        pub fn plus(by: u64) { set val = val + by; }
        pub fn minus(by: u64) { set val = val - by; }
        pub fn divide(by: u64) { set val = val / by; }
    }''')
    old = {'val': U64_MAX}
    for method, arg, error in [('plus',1,'overflow'), ('divide',0,'division by zero')]:
        with pytest.raises(ContractFault, match=error):
            execute_contract(p, old, method, {'by':arg}, caller=addr,owner=addr,block_height=1)
        assert old == {'val':U64_MAX}
    result, gas = execute_contract(p,old,'minus',{'by':1},caller=addr,owner=addr,block_height=1)
    assert result['val'] == U64_MAX-1 and old['val'] == U64_MAX and gas > 0
    with pytest.raises(ContractFault, match='gas'):
        execute_contract(p,old,'minus',{'by':1},caller=addr,owner=addr,block_height=1,gas_limit=1)


def test_contract_deploy_call_owner_auth_and_chain_replay():
    chain, alice, bob, _, vals = chainfixture()
    address = deploy(chain, alice, vals)
    assert address in chain['state']['contracts']
    assert chain['state']['contracts'][address]['storage']['count'] == 0
    assert address != alice['address']
    # recipient has no native token transfer entrypoint
    with pytest.raises(Reject,match='native transfer'):
        proposal(chain,[create_signed_tx(alice,address,5,2)])
    # Bob is public caller and has gas fee
    local_finalize(chain, [create_signed_tx(alice,bob['address'],50,2)], vals)
    local_finalize(chain, [call(bob,address,'increment',{'by':5},1)], vals)
    assert chain['state']['contracts'][address]['storage']['count'] == 5
    before = copy.deepcopy(chain)
    with pytest.raises(Reject,match='owner-only'):
        proposal(chain,[call(bob,address,'pause',{'on':True},2)])
    assert chain == before
    with pytest.raises(Reject,match='FORTE require'):
        proposal(chain,[call(bob,address,'increment',{'by':99},2)])
    assert chain == before
    local_finalize(chain,[call(alice,address,'pause',{'on':True},3)],vals)
    with pytest.raises(Reject):
        proposal(chain,[call(bob,address,'increment',{'by':1},2)])
    assert verify_chain(chain)
    assert partition_roots(chain['state']) != partition_roots(make_genesis(alice['address'],chain['genesis']['validator_set'])['state'])


def test_serial_threads_processes_same_contract_and_separate_contracts():
    chain, alice, bob, carol, vals = chainfixture()
    addr1 = deploy(chain,alice,vals)
    # fund both senders (fees); initial alice nonce 1
    local_finalize(chain,[create_signed_tx(alice,bob['address'],50,2),
                          create_signed_tx(alice,carol['address'],50,3)],vals)
    # two senders -> same contract conflicts even though no balance transfers
    txs = [call(bob,addr1,'increment',{'by':4},1),call(carol,addr1,'increment',{'by':3},1)]
    assert execution_plan(txs)['waves'] == [[0],[1]]
    serial,_ = execute_transactions(chain['state'],txs,block_height=3,backend='serial')
    thread,_ = execute_transactions(chain['state'],txs,block_height=3,backend='thread',workers=2)
    process,_ = execute_transactions(chain['state'],txs,block_height=3,backend='process',workers=2)
    assert serial == thread == process
    assert serial['contracts'][addr1]['storage']['count'] == 7
    local_finalize(chain,txs,vals)
    assert verify_chain(chain)


def test_distinct_contracts_can_execute_concurrently():
    chain,alice,bob,carol,vals=chainfixture()
    p=compile_contract(SRC)
    # separate deployed contracts: alice and bob get independent state
    local_finalize(chain,[create_signed_tx(alice,bob['address'],20,1)], vals)
    addr1=deploy(chain,alice,vals)
    addr2=deploy(chain,bob,vals)
    # new calls from different senders, each to separate contract
    txs=[call(alice,addr1,'increment',{'by':7},3),call(bob,addr2,'increment',{'by':8},2)]
    assert execution_plan(txs)['peak_parallel']==2
    a,_=execute_transactions(chain['state'],txs,block_height=4,backend='serial')
    b,_=execute_transactions(chain['state'],txs,block_height=4,backend='thread',workers=2)
    c,_=execute_transactions(chain['state'],txs,block_height=4,backend='process',workers=2)
    assert a==b==c
    assert a['contracts'][addr1]['storage']['count']==7
    assert a['contracts'][addr2]['storage']['count']==8


def test_bad_call_or_bytecode_does_not_charge_or_change_state():
    chain,alice,bob,carol,vals=chainfixture()
    addr=deploy(chain,alice,vals)
    before=copy.deepcopy(chain)
    for policy in [
        {'function':'increment','args':{'by':True},'gas_limit':2048},
        {'function':'increment','args':{'by':2},'gas_limit':1},
        {'function':'increment','args':{'by':1},'gas_limit':2049},
        {'function':'increment','args':{},'gas_limit':2048},
        {'function':'inject','args':{},'gas_limit':2048},
    ]:
        with pytest.raises(Reject):
            proposal(chain,[create_signed_tx(alice,addr,0,2,kind='call_contract',policy=policy)])
        assert chain == before
    p=compile_contract(SRC)
    p['code_hash']='0'*64
    with pytest.raises(Reject,match='invalid FORTE'):
        proposal(chain,[create_signed_tx(alice,alice['address'],0,2,kind='deploy_contract',policy={'program':p})])


def test_contract_address_is_nonce_domain_separated_and_deterministic():
    chain,alice,bob,carol,vals=chainfixture()
    one=derived_address(alice['address'],1)
    assert len(one)==45 and one.startswith('fort1')
    assert one==derived_address(alice['address'],1)
    assert one != derived_address(alice['address'],2)
    assert one != derived_address(bob['address'],1)

def test_logical_short_circuit_is_safe_and_metered():
    caller='fort1'+'a'*40
    p=compile_contract('''contract ShortCircuit {
        state count: u64 = 0;
        pub fn safe() {
            require (true || (1 / 0 == 0));
            require (!(false && (1 / 0 == 0)));
            set count = count + 1;
        }
    }''')
    out,gas=execute_contract(p, {'count':0}, 'safe', {}, caller=caller,owner=caller,block_height=1)
    assert out['count']==1 and 0<gas<20


def test_short_circuit_malicious_nested_bytecode_rejected():
    p=compile_contract('contract X { pub fn f() { require (true || false); } }')
    p['functions']['f']['code'][1]=['SC_OR', [['PUSH_UINT', 1]]]
    p['code_hash']=digest({k:v for k,v in p.items() if k!='code_hash'})
    with pytest.raises(CompileError): verify_program(p)
