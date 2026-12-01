"""FORTE v3 ownership and atomic cross-contract sandbox tests."""
import copy
import pytest
from fortress.crypto import digest, new_wallet
from fortress.forte_contract import (compile_contract, CompileError, ContractFault,
    verify_program, execute_contract_result)
from fortress.forte_runtime import execute_atomic_call
from fortress.core import (create_signed_tx, make_genesis, local_finalize,
    verify_chain, Reject, derived_address)

ALICE = 'fort1' + 'a'*40
BOB = 'fort1' + 'b'*40
CAROL = 'fort1' + 'c'*40


def program(source):
    return compile_contract(source)


def vault(extra=''):
    return f'''contract Vault {{
        state available: resource = 100;
        state escrow: resource = 0;
        invariant (balance(available) + balance(escrow) == 100);
        pub view fn total() -> u64 {{ return balance(available) + balance(escrow); }}
        pub fn lock(n: u64) -> u64 {{
            {extra}
            let ticket: resource = take available(n);
            put ticket -> escrow;
            return balance(escrow);
        }}
    }}'''


def registry():
    child=program('''contract Receiver {
        state counter: u64 = 0;
        pub fn add(n: u64) { require(n < 20); set counter = counter + n; }
        pub view fn get() -> u64 { return counter; }
    }''')
    parent=program(f'''contract Parent {{
        state count: u64 = 2;
        pub fn update(n: u64) {{
          set count = count + n;
          invoke "{BOB}".add(n = n);
        }}
    }}''')
    return {ALICE:{'program':parent,'storage':{'count':2},'owner':CAROL},
            BOB:{'program':child,'storage':{'counter':0},'owner':CAROL}}


def test_linear_success_and_return():
    p=program(vault()); assert p['version']==3
    state, gas, result, events=execute_contract_result(p, {'available':100,'escrow':0},'lock',{'n':8},
        caller=CAROL, owner=CAROL, block_height=2)
    assert state=={'available':92,'escrow':8}
    assert result==8 and gas>0 and not events


@pytest.mark.parametrize('part', [
    'let ticket: resource = take available(5); return 1;',
    'let ticket: resource = take available(5); put ticket -> escrow; put ticket -> escrow;',
    'let ticket: resource = take available(5); let copy: u64 = ticket; put ticket -> escrow;',
    'let ticket: resource = take available(5); if (n > 0) { put ticket -> escrow; } return 1;',
    'let ticket: resource = take available(5); require(balance(ticket) > 0); put ticket -> escrow;',
])
def test_linear_rejected_statistically(part):
    with pytest.raises(CompileError):
        program('contract Bad {state available: resource = 100; state escrow: resource = 0; pub fn bad(n: u64) -> u64 {' + part + 'return 1;} }')


def test_resource_transfer_failure_atomic():
    p=program(vault())
    original={'available':100,'escrow':0}
    for bad in (101,2**64-1):
        with pytest.raises(ContractFault):
            execute_contract_result(p,original,'lock',{'n':bad},caller=CAROL,owner=CAROL,block_height=1)
    assert original=={'available':100,'escrow':0}


def test_invalid_bytecode_rejected_even_if_hash_is_recomputed():
    p=program(vault())
    code=p['functions']['lock']['code']
    code.insert(0,['LOAD_LOCAL','ticket'])  # undeclared and illegally copyable
    p['functions']['lock']['effects']['writes'] = sorted(set(p['functions']['lock']['effects']['writes']))
    p['code_hash']=digest({k:v for k,v in p.items() if k != 'code_hash'})
    with pytest.raises(CompileError): verify_program(p)


def test_nested_contract_success_and_atomic_failure():
    orig=registry()
    changed, gas, _, events=execute_atomic_call(orig,ALICE,'update',{'n':7},caller=CAROL,block_height=2)
    assert changed[ALICE]['storage']['count']==9
    assert changed[BOB]['storage']['counter']==7
    assert orig[ALICE]['storage']['count']==2 and orig[BOB]['storage']['counter']==0
    assert gas>=4
    with pytest.raises(ContractFault):
        execute_atomic_call(orig,ALICE,'update',{'n':20},caller=CAROL,block_height=2)
    assert orig[ALICE]['storage']['count']==2 and orig[BOB]['storage']['counter']==0
    with pytest.raises(ContractFault):
        execute_atomic_call(orig,ALICE,'update',{'n':7},caller=CAROL,block_height=2,gas_limit=4)
    assert orig[ALICE]['storage']['count']==2


def test_nested_call_uses_contract_identity_not_transaction_origin():
    # Child owner-only method must NOT inherit the human transaction origin.
    child=program('contract Receiver {state n: u64 = 1; fn change() {set n = 2;} }')
    parent=program(f'contract Parent {{pub fn trigger() {{invoke "{BOB}".change();}}}}')
    regs={ALICE:{'program':parent,'owner':CAROL,'storage':{}},
          BOB:{'program':child,'owner':CAROL,'storage':{'n':1}}}
    with pytest.raises(ContractFault,match='owner-only'):
        execute_atomic_call(regs,ALICE,'trigger',{},caller=CAROL,block_height=2)


def test_reentrancy_A_B_A_denied_and_rolled_back():
    p=program(f'contract A {{state n: u64 = 0; pub fn a() {{set n = n + 1;invoke "{BOB}".b();}}}}')
    q=program(f'contract B {{state n: u64 = 0; pub fn b() {{set n = n + 1;invoke "{ALICE}".a();}}}}')
    regs={ALICE:{'program':p,'owner':CAROL,'storage':{'n':0}}, BOB:{'program':q,'owner':CAROL,'storage':{'n':0}}}
    with pytest.raises(ContractFault,match='reentrancy'):
        execute_atomic_call(regs,ALICE,'a',{},caller=CAROL,block_height=1)
    assert all(x['storage']['n']==0 for x in regs.values())


def test_absent_target_and_readonly_invoke_rejected():
    with pytest.raises(CompileError,match='view'):
        program(f'contract A {{pub view fn f() -> u64 {{invoke "{BOB}".add(n=1);return 1;}}}}')
    p=program(f'contract A {{pub fn f() {{invoke "{BOB}".add(n=1);}}}}')
    regs={ALICE:{'program':p,'owner':CAROL,'storage':{}}}
    with pytest.raises(ContractFault,match='target not found'):
        execute_atomic_call(regs,ALICE,'f',{},caller=CAROL,block_height=1)


def test_on_chain_two_contract_invocation_and_replay():
    wallet=new_wallet()
    validators=[new_wallet() for _ in range(4)]
    chain=make_genesis(wallet['address'],[{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in validators])
    chain['origin'] = {'initial_address':wallet['address'], 'supply':chain['total_supply']}
    # Child and parent addresses are known deterministically from sender nonce.
    child_addr=derived_address(wallet['address'],1)
    parent_addr=derived_address(wallet['address'],2)
    child=program('contract Receiver {state n: u64 = 0; pub fn add(by: u64) {set n = n + by;} }')
    parent=program(f'contract Parent {{state n: u64 = 0;pub fn do_it(by: u64) {{set n = n + by;invoke "{child_addr}".add(by=by);}}}}')
    from fortress.core import payload_tx
    txs=[]
    for idx,p in enumerate((child,parent),1):
        txs.append(create_signed_tx(wallet,wallet['address'],0,idx,kind='deploy_contract',policy={'program':p}))
    local_finalize(chain,txs,validators)
    assert child_addr in chain['state']['contracts'] and parent_addr in chain['state']['contracts']
    call=create_signed_tx(wallet,parent_addr,0,3,kind='call_contract',policy={'function':'do_it','args':{'by':9},'gas_limit':500})
    local_finalize(chain,[call],validators)
    assert chain['state']['contracts'][child_addr]['storage']['n']==9
    assert chain['state']['contracts'][parent_addr]['storage']['n']==9
    assert verify_chain(chain)


def test_conflicting_nested_callees_are_serialized_even_for_independent_senders():
    from fortress.parallel import execution_plan, execute_transactions
    from fortress.core import CHAIN_ID
    owner=new_wallet(); other=new_wallet()
    validators=[new_wallet() for _ in range(4)]
    chain=make_genesis(owner['address'], [{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in validators])
    receiver_addr=derived_address(owner['address'],1)
    parents=[derived_address(owner['address'],2), derived_address(owner['address'],3)]
    programs=[program('contract T {state n: u64 = 0;pub fn add(v:u64){set n = n + v;}}')]
    programs += [program(f'contract X {{pub fn run(v:u64) {{invoke "{receiver_addr}".add(v=v);}}}}') for _ in range(2)]
    deploy=[create_signed_tx(owner,owner['address'],0,i,kind='deploy_contract',policy={'program':p})
            for i,p in enumerate(programs,1)]
    local_finalize(chain,deploy,validators)
    local_finalize(chain,[create_signed_tx(owner,other['address'],50,4)],validators)
    txs=[create_signed_tx(owner,parents[0],0,5,kind='call_contract',policy={'function':'run','args':{'v':1},'gas_limit':500}),
         create_signed_tx(other,parents[1],0,1,kind='call_contract',policy={'function':'run','args':{'v':2},'gas_limit':500})]
    plan=execution_plan(txs,state=chain['state'])
    assert plan['peak_parallel']==1
    assert plan['wave_count']==2
    serial,_=execute_transactions(chain['state'],txs,block_height=3,backend='serial')
    threaded,_=execute_transactions(chain['state'],txs,block_height=3,backend='thread')
    assert serial==threaded
    assert serial['contracts'][receiver_addr]['storage']['n']==3


def test_bounded_model_checker_and_audit():
    from fortress.forte_audit import audit_program, bounded_model_check
    p=program(vault())
    audit=audit_program(p)
    assert audit['verified_bytecode'] is True
    outcome=bounded_model_check(p,depth=3,domain=(0,1,3,100),max_probes=500)
    assert not outcome['truncated']
    assert outcome['states_seen']>=3
    assert outcome['valid']>0 and outcome['rejected']>0


def test_unsafe_compiled_resource_local_copy_rejected():
    p=program(vault())
    code=p['functions']['lock']['code']
    index=next(i for i,op in enumerate(code) if op[0]=='TAKE_RESOURCE')
    code.insert(index+1,['LOAD_LOCAL','ticket'])
    code.insert(index+2,['STORE_LOCAL','cloned'])
    p['code_hash']=digest({k:v for k,v in p.items() if k!='code_hash'})
    with pytest.raises(CompileError): verify_program(p)


def test_v3_malformed_opcode_mutations_fail_closed():
    import random
    rng=random.Random(20261116)
    original=program(vault())
    for _ in range(200):
        p=copy.deepcopy(original)
        at=rng.randrange(len(p['functions']['lock']['code']))
        bad=[['UNKNOWN_CODE'], ['PUSH_UINT',-1], ['PUT_RESOURCE','not_owned','escrow'],
             ['TAKE_RESOURCE','free','bad'],['INVOKE',BOB,'fake',[['n','resource']]],
             ['LOAD_LOCAL','ticket'], ['STORE_STATE','free']][rng.randrange(7)]
        p['functions']['lock']['code'].insert(at,bad)
        p['code_hash']=digest({k:v for k,v in p.items() if k!='code_hash'})
        with pytest.raises(CompileError): verify_program(p)
