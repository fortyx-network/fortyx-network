"""FORTE v5 future compact-proof policy: fail-closed, non-authorizing tests."""
import copy
import pytest

from fortress.crypto import digest, new_wallet
from fortress.crypto_router import (
    ML, FN, FN1024, select_signature, compact_proof_plan,
    required_algorithm_for_contract, SignaturePolicyError,
)
from fortress.forte_contract import (
    compile_contract, verify_program, execute_contract_result,
    check_invariants, CompileError, ContractFault,
)
from fortress.core import (make_genesis, proposal, create_signed_tx, Reject,
                           local_finalize, derived_address, verify_chain)

SOURCE = '''contract CompactVault {
    signatures auto;
    signatures compact_proof prefer fn_dsa_1024;
    parallel auto;
    state free: resource = 100;
    state reserved: resource = 0;
    invariant (balance(free) + balance(reserved) == 100);
    pub fn lock(n: u64) -> u64 {
        require(n > 0);
        let ticket: resource = take free(n);
        put ticket -> reserved;
        return balance(reserved);
    }
}'''


def test_v5_manifest_compiles_and_executes():
    p = compile_contract(SOURCE)
    assert p['version'] == 5
    assert p['signatures'] == 'auto' and p['parallel'] == 'auto'
    assert p['compact_proof'] == 'prefer_fn_dsa_1024'
    assert verify_program(p)
    assert required_algorithm_for_contract(p, 'contract_call') == ML
    storage, gas, result, _ = execute_contract_result(
        p, {'free':100,'reserved':0}, 'lock', {'n':10},
        caller='fort1'+'1'*40, owner='fort1'+'1'*40, block_height=1)
    assert storage == {'free':90,'reserved':10} and result==10 and gas>0


@pytest.mark.parametrize('text', [
    'signatures compact_proof prefer fn_dsa_512;',
    'signatures compact_proof prefer fn_dsa_1024; signatures compact_proof prefer fn_dsa_1024;',
    'signatures compact_proof prefer fn_dsa_1024; signatures legacy;',
])
def test_invalid_compact_policy_is_compile_error(text):
    source = SOURCE.replace('signatures compact_proof prefer fn_dsa_1024;', text)
    with pytest.raises(CompileError): compile_contract(source)


def test_tampering_compiled_policy_fails_even_if_hash_recomputed():
    for new in ['prefer_fn_dsa_512','allow_ed25519','active_fn_dsa_1024',None,True]:
        p = compile_contract(SOURCE)
        p['compact_proof'] = new
        p['code_hash'] = digest({k:v for k,v in p.items() if k!='code_hash'})
        with pytest.raises(CompileError): verify_program(p)


def test_missing_compact_profile_on_v5_is_rejected():
    p = compile_contract(SOURCE)
    del p['compact_proof']
    p['code_hash'] = digest({k:v for k,v in p.items() if k!='code_hash'})
    with pytest.raises(CompileError): verify_program(p)


def test_compact_plan_rejects_unavailable_fn():
    plan=compact_proof_plan()
    assert plan['future_preferred'] == FN1024
    assert plan['future_preferred_level']==5
    assert plan['min_security_level']==3
    assert plan['current_algorithm']==ML
    assert plan['fn_dsa_activated'] is False
    higher=compact_proof_plan(minimum_security_level=5)
    assert higher['current_algorithm'] is None and higher['current_status'].startswith('REJECT')
    strict=compact_proof_plan(strict_compact=True)
    assert strict['current_algorithm'] is None and strict['current_status'].startswith('REJECT')
    with pytest.raises(SignaturePolicyError): select_signature('compact_proof',[ML, FN1024], require_compact=True)
    with pytest.raises(SignaturePolicyError): select_signature('compact_proof',[FN1024], activated=frozenset({ML,FN1024}))
    with pytest.raises(SignaturePolicyError): select_signature('compact_proof',[ML,FN], activated=frozenset({ML,FN}))


def test_policy_hash_stable_and_rejects_bad_inputs():
    assert compact_proof_plan()['policy_hash'] == compact_proof_plan()['policy_hash']
    for invalid in [-1,0,6,True,'3',3.0]:
        with pytest.raises(SignaturePolicyError): compact_proof_plan(minimum_security_level=invalid)
    with pytest.raises(SignaturePolicyError): compact_proof_plan(strict_compact=1)


def test_v4_invariant_must_be_enforced():
    legacy=SOURCE.replace('    signatures compact_proof prefer fn_dsa_1024;\n', '')
    p=compile_contract(legacy)
    assert p['version']==4
    with pytest.raises(ContractFault):
        check_invariants(p,{'free':99,'reserved':0})


def test_v5_invariant_must_be_enforced():
    p=compile_contract(SOURCE)
    with pytest.raises(ContractFault):
        check_invariants(p,{'free':110,'reserved':0})


def test_deploy_v5_requires_ml_signature_and_stores_manifest():
    normal=new_wallet()
    pq=new_wallet(ML)
    validators=[new_wallet() for _ in range(4)]
    chain=make_genesis(normal['address'],
        [{'algorithm':v['algorithm'],'public_key':v['public_key']} for v in validators])
    chain['origin'] = {'initial_address': normal['address'], 'supply': chain['total_supply']}
    p=compile_contract(SOURCE)
    invalid=create_signed_tx(normal,normal['address'],0,1,kind='deploy_contract',policy={'program':p})
    with pytest.raises(Reject,match='requires activated PQ'):
        proposal(chain,[invalid])
    local_finalize(chain,[create_signed_tx(normal,pq['address'],100,1)],validators)
    deploy=create_signed_tx(pq,pq['address'],0,1,kind='deploy_contract',policy={'program':p})
    local_finalize(chain,[deploy],validators)
    addr=derived_address(pq['address'],1)
    assert chain['state']['contracts'][addr]['program']['compact_proof']=='prefer_fn_dsa_1024'
    local_finalize(chain,[create_signed_tx(pq,addr,0,2,kind='call_contract',
        policy={'function':'lock','args':{'n':8},'gas_limit':2048})],validators)
    assert chain['state']['contracts'][addr]['storage']=={'free':92,'reserved':8}
    assert verify_chain(chain)


def test_dashboard_has_explicitly_inactive_future_profile(tmp_path):
    from fortress.network import init
    from fortress.dashboard import Dashboard
    from fortress.crypto import DEMO
    home=tmp_path/'devnet'
    init(home,DEMO,4)
    d=Dashboard(home/'node0',network_base_port=26890,network_count=4)
    info=d.api('/api/auto',{})
    assert info['compact_proof_future_plan']['future_preferred']==FN1024
    assert info['compact_proof_future_plan']['fn_dsa_activated'] is False
    assert info['compact_proof_strict_now'].startswith('REJECT')
    assert info['signature_selection']['compact_proof']==ML
