import pytest

from forte_lang.contract import CompileError, ContractFault, compile_contract, execute_contract_result
from forte_lang.debugger import LiveDebugSession

ADDRESS = 'fort1' + '1' * 40
CONTEXT = dict(caller=ADDRESS, owner=ADDRESS, block_height=1)


def program(statements):
    return compile_contract(
        'contract C { state a: resource = 10; state b: resource = 0; '
        'pub fn f(flag: bool) -> u64 { ' + statements + ' } }'
    )


def test_repeat_creates_fresh_iteration_bindings_and_preserves_outer_resource():
    compiled = program('''
        let keep: resource = take a(1);
        repeat 3 {
            let payment: resource = take a(2);
            let renamed: resource = move payment;
            put renamed -> b;
        }
        put keep -> a;
        return balance(b);
    ''')
    result = execute_contract_result(compiled, {'a': 10, 'b': 0}, 'f', {'flag': False}, **CONTEXT)
    assert result[0] == {'a': 4, 'b': 6}
    assert result[2] == 6


def test_reused_local_names_in_flattened_borrow_scopes_have_distinct_slots():
    compiled = program('''
        borrow a {
            let temp = 1;
            let item: resource = take b(temp - 1);
            put item -> b;
        }
        let _forte_slot_1 = 2;
        borrow b {
            let temp = 3;
            let item: resource = take a(temp);
            put item -> a;
        }
        let temp = 4;
        return temp + _forte_slot_1;
    ''')
    result = execute_contract_result(compiled, {'a': 10, 'b': 0}, 'f', {'flag': False}, **CONTEXT)
    assert result[0] == {'a': 10, 'b': 0}
    assert result[2] == 6


@pytest.mark.parametrize('count', ['0', '33', 'flag', 'true'])
def test_repeat_count_is_bounded_and_static(count):
    with pytest.raises(CompileError, match='repeat count must be an integer literal'):
        program(f'repeat {count} {{ }} return 0;')


def test_repeat_boundary_and_expanded_budget():
    program('repeat 32 { } return 0;')
    with pytest.raises(CompileError, match='expanded repeat exceeds instruction budget'):
        program('repeat 32 { repeat 32 { } } return 0;')


@pytest.mark.parametrize(('body', 'message'), [
    ('put item -> a;', 'preserve outer resource ownership'),
    ('let dropped: resource = take a(1);', 'lexical scope'),
    ('borrow a { let temp: resource = take a(1); put temp -> b; }', 'immutably borrowed'),
])
def test_repeat_ownership_rules(body, message):
    with pytest.raises(CompileError, match=message):
        program(f'let item: resource = take a(1); repeat 2 {{ {body} }} put item -> a; return 0;')


def test_repeat_failure_on_later_iteration_preserves_original_storage():
    compiled = program('repeat 2 { move a -> b(6); } return balance(b);')
    storage = {'a': 10, 'b': 0}
    with pytest.raises(ContractFault, match='create or lose assets'):
        execute_contract_result(compiled, storage, 'f', {'flag': False}, **CONTEXT)
    assert storage == {'a': 10, 'b': 0}
    session = LiveDebugSession(compiled, 'f', {'flag': False}, storage=storage, **CONTEXT)
    assert session.resume(breakpoints=[(3, 1, 1)])['storage'] == {'a': 4, 'b': 6}
    assert session.step()['status'] == 'failed'
    assert storage == {'a': 10, 'b': 0}


def test_iteration_variable_does_not_escape():
    with pytest.raises(CompileError, match='unknown identifier/literal item'):
        program('repeat 1 { let item = 1; } return item;')


def test_live_debug_can_break_and_step_inside_invariant():
    from forte_lang.contract import MAX_INSTRUCTIONS
    from forte_lang.debugger import debug_run

    source = '''
        contract C {
            state count: u64 = 0;
            invariant (count == 0 || count < 3);
            pub fn f(value: u64) { set count = value; }
        }
    '''
    compiled = compile_contract(source)
    session = LiveDebugSession(compiled, 'f', {'value': 3}, **CONTEXT)
    invariant_start = (MAX_INSTRUCTIONS, 0, 0)
    snapshot = session.resume(breakpoints=[invariant_start])
    assert snapshot['pc'] == invariant_start
    assert snapshot['phase'] == 'invariant'
    assert snapshot['storage'] == {'count': 3}
    assert snapshot['gas_used'] == 2
    short_circuit_body = (MAX_INSTRUCTIONS, 0, 3, 1, 0)
    assert session.resume(breakpoints=[short_circuit_body])['pc'] == short_circuit_body
    failure = session.resume()
    assert failure['last_instruction_pc'] == (MAX_INSTRUCTIONS, 0, 4)
    assert failure['result'] == debug_run(source, 'f', {'value': 3}, **CONTEXT)
    assert failure['result']['rollback']
    passed = LiveDebugSession(compiled, 'f', {'value': 2}, **CONTEXT).resume()
    assert passed['result'] == debug_run(source, 'f', {'value': 2}, **CONTEXT)
    assert passed['result']['gas_used'] > passed['result']['total_steps']
