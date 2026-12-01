import pytest

from forte_lang.contract import (
    CompileError, ContractFault, compile_contract, execute_contract_result, verify_program,
)

ADDRESS = 'fort1' + '1' * 40
CONTEXT = dict(caller=ADDRESS, owner=ADDRESS, block_height=1)
SOURCE = '''
contract Vault {
    state reserve: resource = 6;
    state paid: resource = 0;
    pub fn pay(target: u64) -> u64 {
        let kept: resource = take reserve(1);
        while (balance(paid) < target) limit 4 {
            let payment: resource = take reserve(1);
            put payment -> paid;
        }
        put kept -> reserve;
        return balance(paid);
    }
}
'''


@pytest.mark.parametrize(('target', 'paid'), [(0, 0), (2, 2), (4, 4), (10, 4)])
def test_while_condition_and_limit(target, paid):
    code = compile_contract(SOURCE)
    verify_program(code)
    storage = {'reserve': 6, 'paid': 0}
    trace = []
    final, _, result, _ = execute_contract_result(
        code, storage, 'pay', {'target': target}, trace_hook=trace.append, **CONTEXT,
    )
    assert final == {'reserve': 6 - paid, 'paid': paid}
    assert result == paid
    assert storage == {'reserve': 6, 'paid': 0}
    # Predicate reads occur once per executed iteration plus at most one false
    # check. The method reads paid once more when returning.
    assert sum(step['opcode'] == 'LOAD_RESOURCE_BALANCE' for step in trace) == min(paid + 1, 4) + 1


@pytest.mark.parametrize(('old', 'new', 'error'), [
    ('limit 4', 'limit 0', 'between 1 and 32'),
    ('limit 4', 'limit 33', 'between 1 and 32'),
    ('limit 4', 'limit target', 'integer literal'),
    ('balance(paid) < target', 'target', 'condition must be bool'),
    ('put payment -> paid;', '', 'resource cannot escape'),
    ('put payment -> paid;', 'put payment -> paid; put kept -> reserve;', 'preserve outer resource'),
    ('put payment -> paid;', 'put payment -> paid; borrow paid { move paid -> reserve(1); }',
     'immutably borrowed'),
])
def test_while_errors(old, new, error):
    with pytest.raises(CompileError, match=error):
        compile_contract(SOURCE.replace(old, new))


def test_failure_and_gas_exhaustion_rollback():
    artifact = compile_contract(SOURCE)
    storage = {'reserve': 2, 'paid': 0}
    with pytest.raises(ContractFault, match='resource take invalid'):
        execute_contract_result(artifact, storage, 'pay', {'target': 4}, **CONTEXT)
    with pytest.raises(ContractFault, match='gas exceeded'):
        execute_contract_result(artifact, storage, 'pay', {'target': 1}, gas_limit=7, **CONTEXT)
    assert storage == {'reserve': 2, 'paid': 0}


def test_max_while_limit_and_total_instruction_budget():
    template = 'contract C {{ pub fn run() {{ {body} }} }}'
    compile_contract(template.format(body='while (false) limit 32 {}'))
    with pytest.raises(CompileError, match='expanded while exceeds instruction budget'):
        compile_contract(template.format(body='while (false) limit 32 { repeat 16 {} }'))


def test_contextual_loop_names_remain_usable():
    source = 'contract C { pub fn run() -> u64 { let while = 1; let limit = while; return limit; } }'
    assert execute_contract_result(compile_contract(source), {}, 'run', {}, **CONTEXT)[2] == 1
