"""FORTE 0.6 security regressions: v1 compatibility and v2 verified, bounded effects."""
import copy
import pytest
from fortress.crypto import digest, new_wallet
from fortress.forte_contract import (compile_contract, execute_contract_result, execute_contract,
                                     verify_program, CompileError, ContractFault, MAX_GAS)
from fortress.core import (make_genesis, create_signed_tx, local_finalize, verify_chain,
                           derived_address, Reject, proposal)

ADDR = 'fort1' + 'a' * 40
SRC = '''contract SafeTreasury {
    state reserve: u64 = 50;
    state frozen: bool = false;
    event Debit(value: u64, destination: address);
    pub view fn current() -> u64 { return reserve; }
    pub view fn active() -> bool { return !frozen; }
    pub fn debit(value: u64, destination: address) -> u64 {
        require (!frozen && reserve >= value);
        set reserve = reserve - value;
        emit Debit(value, destination);
        return reserve;
    }
    fn freeze() { set frozen = true; }
    pub fn maybe(by: u64) -> u64 {
        if (by > reserve) { return reserve; }
        else { return by; }
    }
}'''


def call(program, function, args=None, storage=None, **opts):
    return execute_contract_result(program, storage or {'reserve':50,'frozen':False},
                                   function, args or {}, caller=ADDR, owner=ADDR,
                                   block_height=4, **opts)


def rehash(program):
    program['code_hash'] = digest({k:v for k,v in program.items() if k != 'code_hash'})


def test_v2_bytecode_typecheck_and_determinism():
    p = compile_contract(SRC)
    assert p == compile_contract(SRC)
    assert p['version'] == 2 and verify_program(p)
    assert p['functions']['debit']['return_type'] == 'u64'
    assert p['functions']['current']['mode'] == 'view'
    assert p['functions']['debit']['effects'] == {
        'reads': ['frozen', 'reserve'], 'writes':['reserve'], 'events':['Debit']}
    assert p['events']['Debit'] == [['value','u64'], ['destination','address']]


def test_view_returns_value_without_mutation():
    p=compile_contract(SRC)
    state,gas,result,events=call(p,'current',readonly=True)
    assert state == {'reserve':50,'frozen':False} and result == 50 and events == [] and 0 < gas < 16
    assert call(p,'active',readonly=True)[2] is True
    with pytest.raises(ContractFault, match='view'):
        call(p,'debit',{'value':1,'destination':ADDR},readonly=True)


def test_emission_and_typed_return():
    p=compile_contract(SRC)
    state,gas,result,events=call(p,'debit',{'value':7,'destination':ADDR})
    assert state['reserve'] == 43 and result == 43 and gas > 0
    assert events == [{'event':'Debit','fields':{'value':7,'destination':ADDR}}]
    assert call(p,'maybe',{'by':6})[2] == 6
    assert call(p,'maybe',{'by':90})[2] == 50
    assert execute_contract(p, {'reserve':50,'frozen':False}, 'current', {}, caller=ADDR, owner=ADDR, block_height=2)[0]['reserve'] == 50


@pytest.mark.parametrize('bad', [
    'contract X { pub view fn f() -> u64 { return true; } }',
    'contract X { pub view fn f() -> u64 { if(true){return 1;} } }',
    'contract X { pub view fn f() -> u64 { require(true); } }',
    'contract X { state n: u64 = 0; pub view fn f() -> u64 { set n = 5; return n; } }',
    'contract X { event Updated(n: u64); pub view fn f() -> bool { emit Updated(5); return true; } }',
    'contract X { event Updated(n: u64); pub fn f() { emit Updated(true); } }',
    'contract X { pub fn f() { return 4; } }',
    'contract X { pub fn f() -> bool { return 3; } }',
    'contract X { event Updated(n: u64); event Updated(n: bool); pub fn f() {} }',
    'contract X { pub fn f() { emit Missing(5); } }',
])
def test_static_errors(bad):
    with pytest.raises(CompileError): compile_contract(bad)


@pytest.mark.parametrize('mutation', [
    lambda p: p['functions']['current']['code'].insert(0,['PUSH_UINT',1]),
    lambda p: p['functions']['current']['code'].append(['HOST_IO', 'abc']),
    lambda p: p['functions']['current']['code'].insert(0,['STORE_STATE','reserve']),
    lambda p: p['functions']['current']['code'].append(['EMIT','Debit',0]),
    lambda p: p['functions']['debit']['code'].__setitem__(-1,['RETURN','bogus']),
    lambda p: p['functions']['current'].update({'mode':'unsafe'}),
    lambda p: p['functions']['current']['effects'].update({'writes':['reserve']}),
    lambda p: p['events']['Debit'][1].__setitem__(1, 'u64'),
])
def test_untrusted_bytecode_rejected_even_with_recomputed_hash(mutation):
    p=compile_contract(SRC)
    mutation(p)
    rehash(p)
    with pytest.raises(CompileError): verify_program(p)


def test_failed_call_never_changes_storage_or_emits():
    p=compile_contract(SRC)
    source={'reserve':50,'frozen':False}
    with pytest.raises(ContractFault, match='require'):
        call(p,'debit',{'value':51,'destination':ADDR},storage=source)
    with pytest.raises(ContractFault, match='gas'):
        call(p,'debit',{'value':7,'destination':ADDR},storage=source,gas_limit=3)
    assert source == {'reserve':50,'frozen':False}


def test_legacy_v1_still_valid():
    p=compile_contract('contract Old { state x: u64 = 7; pub fn step() { set x = x + 1; } }')
    assert p['version'] == 1 and verify_program(p)
    s,used = execute_contract(p, {'x':7}, 'step', {}, caller=ADDR,owner=ADDR,block_height=1)
    assert s == {'x':8} and used > 0


def test_chain_commits_receipt_and_replay():
    wallet=new_wallet()
    voters=[new_wallet() for _ in range(4)]
    chain=make_genesis(wallet['address'], [
        {'algorithm':w['algorithm'],'public_key':w['public_key']} for w in voters])
    chain['origin']={'initial_address':wallet['address'], 'supply':chain['total_supply']}
    deploy=create_signed_tx(wallet,wallet['address'],0,1,kind='deploy_contract',policy={'program':compile_contract(SRC)})
    local_finalize(chain,[deploy],voters)
    addr=derived_address(wallet['address'],1)
    tx=create_signed_tx(wallet,addr,0,2,kind='call_contract',policy={
        'function':'debit','args':{'value':8,'destination':ADDR},'gas_limit':MAX_GAS})
    local_finalize(chain,[tx],voters)
    receipt=chain['state']['contracts'][addr]['last_call']
    assert receipt['return_value'] == 42
    assert receipt['events'][0]['event']=='Debit'
    assert verify_chain(chain)
    before=copy.deepcopy(chain)
    bad=create_signed_tx(wallet,addr,0,3,kind='call_contract',policy={
        'function':'debit','args':{'value':999,'destination':ADDR},'gas_limit':MAX_GAS})
    with pytest.raises(Reject,match='reverted'):
        proposal(chain,[bad])
    assert chain==before

INV_SRC = '''contract Guarded {
    state supply: u64 = 10;
    state ceiling: u64 = 15;
    invariant (supply <= ceiling);
    pub fn mint(n: u64) { set supply = supply + n; }
    pub view fn read() -> u64 { return supply; }
}'''


def test_invariant_runs_after_mutation_and_prevents_partial_commit():
    p=compile_contract(INV_SRC)
    assert verify_program(p)
    initial={'supply':10,'ceiling':15}
    state,gas,result,events=execute_contract_result(p,initial,'mint',{'n':5},caller=ADDR,owner=ADDR,block_height=1)
    assert state['supply']==15 and initial['supply']==10
    with pytest.raises(ContractFault,match='invariant failed'):
        execute_contract_result(p,initial,'mint',{'n':6},caller=ADDR,owner=ADDR,block_height=1)
    assert initial=={'supply':10,'ceiling':15}


@pytest.mark.parametrize('source', [
    'contract Bad { state n: u64 = 0; invariant (caller == caller); pub fn f() { } }',
    'contract Bad { state n: u64 = 0; invariant (true || caller == caller); pub fn f() { } }',
    'contract Bad { state n: u64 = 0; invariant (n); pub fn f() { } }',
    'contract Bad { pub fn f() {} invariant (true); }',
])
def test_invariant_static_rejects_context_and_bad_types(source):
    with pytest.raises(CompileError): compile_contract(source)


def test_initial_invariant_rejects_deploy():
    wallet=new_wallet(); voters=[new_wallet() for _ in range(4)]
    chain=make_genesis(wallet['address'],[
        {'algorithm':w['algorithm'],'public_key':w['public_key']} for w in voters])
    invalid='''contract Bad {
       state supply: u64 = 99;
       state max: u64 = 10;
       invariant (supply <= max);
       pub fn f() { }
    }'''
    tx=create_signed_tx(wallet,wallet['address'],0,1,kind='deploy_contract',policy={'program':compile_contract(invalid)})
    with pytest.raises(Reject,match='initial invariant'):
        proposal(chain,[tx])


def test_invariant_forgery_with_correct_hash_rejected():
    p=compile_contract(INV_SRC)
    p['invariants']=[[['PUSH_UINT', 1],['REQUIRE']]]
    rehash(p)
    with pytest.raises(CompileError):verify_program(p)
