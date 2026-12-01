"""FORTE v4 deterministic PQ signature policy / safe local auto concurrency."""
import copy
import pytest
from fortress.crypto import new_wallet, verify, canonical, digest
from fortress.crypto_router import (ML, FN, select_signature, SignaturePolicyError,
                                    sign_for_purpose, required_algorithm_for_contract)
from fortress.forte_contract import (compile_contract, verify_program,
                                     execute_contract_result, CompileError)
from fortress.core import (make_genesis, create_signed_tx, proposal, local_finalize,
                           derived_address, Reject, verify_chain, create_auto_signed_tx)
from fortress.parallel import execute_transactions, execution_plan
from fortress.auto_execution import preview_auto

SOURCE = '''contract Vault {
    signatures auto;
    parallel auto;
    state free: resource = 100;
    state locked: resource = 0;
    invariant (balance(free) + balance(locked) == 100);
    pub view fn get() -> u64 { return balance(free); }
    pub fn lock(n: u64) -> u64 {
        let ticket: resource = take free(n);
        put ticket -> locked;
        return balance(locked);
    }
}'''


def test_compiles_v4_and_vm_executes():
    p = compile_contract(SOURCE)
    assert p['version'] == 4 and p['signatures'] == p['parallel'] == 'auto'
    assert verify_program(p)
    changed, gas, result, events = execute_contract_result(
        p, {'free': 100, 'locked': 0}, 'lock', {'n': 12}, caller='fort1'+'1'*40,
        owner='fort1'+'1'*40, block_height=1)
    assert changed == {'free': 88, 'locked': 12} and result == 12 and gas > 0 and events == []


def test_manifest_cannot_be_tampered_even_with_hash_recomputed():
    p = compile_contract(SOURCE)
    p['signatures'] = 'ed25519-demo'
    p['code_hash'] = digest({k:v for k,v in p.items() if k != 'code_hash'})
    with pytest.raises(CompileError):
        verify_program(p)
    p['signatures'] = 'auto'
    p['parallel'] = 'unchecked'
    p['code_hash'] = digest({k:v for k,v in p.items() if k != 'code_hash'})
    with pytest.raises(CompileError):
        verify_program(p)


@pytest.mark.parametrize('source', [
    'contract Bad {signatures auto; signatures auto; pub fn f() {}}',
    'contract Bad {parallel auto; pub fn f() {}}',  # v4 requires explicit PQ policy
    'contract Bad {signatures legacy; pub fn f() {}}',
    'contract Bad {pub fn f() {} signatures auto;}',
])
def test_compiler_rejects_bad_directives(source):
    with pytest.raises(CompileError):
        compile_contract(source)


def test_signature_auto_fails_closed_no_fn_forgery():
    assert select_signature('contract_call', [ML, FN]).algorithm == ML
    assert select_signature('compact_proof', [ML, FN]).algorithm == ML
    with pytest.raises(SignaturePolicyError):
        select_signature('compact_proof', [FN], require_compact=True)
    with pytest.raises(SignaturePolicyError):
        select_signature('compact_proof', [ML, FN], activated=frozenset({ML, FN}))
    with pytest.raises(SignaturePolicyError):
        select_signature('contract_call', ['ed25519-demo'])
    with pytest.raises(SignaturePolicyError):
        select_signature('contract_call', [ML], activated=frozenset())
    with pytest.raises(SignaturePolicyError):
        select_signature('bad_purpose', [ML])


def test_signer_identity_remains_pinned():
    pq = new_wallet(ML)
    demo = new_wallet()
    payload = b'FORTRESS/TEST/IDENTITY\0hello'
    from fortress.crypto import address
    with pytest.raises(SignaturePolicyError):
        sign_for_purpose({ML:pq}, 'transfer', payload, expected_signer=demo['address'])
    result = sign_for_purpose({ML:pq}, 'transfer', payload, expected_signer=pq['address'])
    assert result['algorithm'] == ML
    assert address(result['algorithm'], result['public_key']) == pq['address']
    separated = b'FORTRESS/FORTE/AUTO-INTENT/V1\0transfer\0' + payload
    assert verify(result['algorithm'], result['public_key'], separated, result['signature'])
    assert not verify(result['algorithm'], result['public_key'], payload, result['signature'])


def test_v4_deploy_requires_pq_and_call_with_pq():
    p = compile_contract(SOURCE)
    demo = new_wallet()
    vals = [new_wallet() for _ in range(4)]
    chain = make_genesis(demo['address'],
        [{'algorithm':w['algorithm'],'public_key':w['public_key']} for w in vals])
    chain['origin'] = {'initial_address': demo['address'], 'supply': chain['total_supply']}
    bad_tx = create_signed_tx(demo, demo['address'],0,1,kind='deploy_contract',policy={'program':p})
    with pytest.raises(Reject, match='requires activated PQ'):
        proposal(chain, [bad_tx])
    assert chain['state']['nonces'].get(demo['address'],0)==0

    pq = new_wallet(ML)
    # Fund a PQ signer; account identity is not silently migrated.
    local_finalize(chain,[create_signed_tx(demo,pq['address'],100,1)],vals)
    tx = create_signed_tx(pq,pq['address'],0,1,kind='deploy_contract',policy={'program':p})
    local_finalize(chain,[tx],vals)
    caddr=derived_address(pq['address'],1)
    assert chain['state']['contracts'][caddr]['program']['version']==4
    local_finalize(chain,[create_signed_tx(pq,caddr,0,2,kind='call_contract',
        policy={'function':'lock','args':{'n':6},'gas_limit':2048})],vals)
    assert chain['state']['contracts'][caddr]['storage']['free']==94
    # Old wallet is validly signed but forbidden by the v4 manifest.
    with pytest.raises(Reject,match='requires activated PQ'):
        proposal(chain,[create_signed_tx(demo,caddr,0,2,kind='call_contract',
            policy={'function':'get','args':{},'gas_limit':2048})])
    assert verify_chain(chain)


def test_smart_parallel_matches_serial_on_independent_and_conflicting_txs():
    a, b, c = [new_wallet() for _ in range(3)]
    vals = [new_wallet() for _ in range(4)]
    chain = make_genesis(a['address'],
        [{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in vals])
    state=copy.deepcopy(chain['state'])
    state['balances'][b['address']]=100
    state['balances'][c['address']]=100
    state['balances'][a['address']]-=200
    receiver=new_wallet()['address']
    txs=[create_signed_tx(a,b['address'],3,1),
         create_signed_tx(b,receiver,2,1),
         create_signed_tx(c,receiver,4,1)]
    before=copy.deepcopy(state)
    plan=preview_auto(txs,state,workers=4)
    assert plan['wave_count']>=2
    out_ref,_=execute_transactions(state,txs,block_height=1,backend='serial')
    out_auto,detail=execute_transactions(state,txs,block_height=1,backend='smart')
    assert out_ref==out_auto and before==state
    assert detail['selected_runtime_backend'] in ('serial','thread')


def test_parallel_contract_conflicts_must_serialize():
    from fortress.crypto import new_wallet
    x,y=[new_wallet() for _ in range(2)]
    p=compile_contract(SOURCE)
    addr='fort1'+'b'*40
    validators = [new_wallet() for _ in range(4)]
    chain=make_genesis(x['address'],[{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in validators])
    chain['state']['contracts'][addr]={'owner':x['address'],'program':p,'storage':{'free':100,'locked':0}}
    # Both target one contract and must be placed in different waves.
    txs=[create_signed_tx(x,addr,0,1,kind='call_contract',policy={'function':'lock','args':{'n':5},'gas_limit':2048}),
         create_signed_tx(y,addr,0,1,kind='call_contract',policy={'function':'lock','args':{'n':5},'gas_limit':2048})]
    plan=execution_plan(txs,state=chain['state'])
    assert plan['peak_parallel']==1 and plan['wave_count']==2


def test_four_pq_transactions_auto_parallel_matches_serial():
    holders = [new_wallet(ML) for _ in range(4)]
    destinations = [new_wallet()['address'] for _ in range(4)]
    vals = [new_wallet() for _ in range(4)]
    chain = make_genesis(holders[0]['address'],
        [{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in vals])
    state = copy.deepcopy(chain['state'])
    for holder in holders[1:]:
        state['balances'][holder['address']] = 1000
    state['balances'][holders[0]['address']] -= 3000
    txs = [create_signed_tx(holder, dst, 8, 1)
           for holder, dst in zip(holders, destinations)]
    assert preview_auto(txs, state)['backend'] == 'thread'
    before = copy.deepcopy(state)
    out_a, _ = execute_transactions(state, txs, block_height=1,
                                    workers=1, backend='serial')
    out_b, details = execute_transactions(state, txs, block_height=1,
                                          workers=4, backend='smart')
    assert details['selected_runtime_backend'] == 'thread'
    assert out_a == out_b and state == before


def test_auto_signed_transaction_keeps_account_identity_and_domain():
    pq = new_wallet(ML)
    demo = new_wallet()
    receiver = new_wallet()['address']
    with pytest.raises(Reject, match='identity change'):
        create_auto_signed_tx({ML:pq}, receiver, 5, 1,
                              expected_sender=demo['address'])
    tx = create_auto_signed_tx({ML:pq}, receiver, 5, 1,
                               expected_sender=pq['address'])
    assert tx['auth']['algorithm'] == ML
    assert tx['sender'] == pq['address']
    from fortress.core import DOMAIN_TX
    assert verify(ML, pq['public_key'], DOMAIN_TX + canonical({k:v for k,v in tx.items() if k!='auth'}),
                  tx['auth']['signature'])


def test_read_only_dashboard_auto_policy_api(tmp_path):
    from fortress.network import init
    from fortress.dashboard import Dashboard
    from fortress.crypto import DEMO
    home = tmp_path / 'dashboard-auto'
    init(home, DEMO, 4)
    dashboard = Dashboard(home / 'node0', network_base_port=26400, network_count=4)
    info = dashboard.api('/api/auto', {})
    assert info['signature_selection']['contract_call'] == ML
    assert 'NOT ACTIVE' in info['fn_dsa']
    assert info['local_execution_backend'] in ('smart', 'serial', 'auto', 'thread')
    assert 'private_key' not in repr(info)
