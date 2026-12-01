import pytest

from forte_lang.contract import CompileError, compile_contract, execute_contract_result, verify_program
from forte_lang.ir import make_ir, verify_ir

ADDRESS = 'fort1' + '1' * 40
SOURCE = '''
contract Vault {
    state reserve: resource = 6;
    state paid: resource = 0;
    state count: u64 = 0;
    pub fn check(flag: bool) -> u64 {
        let part: resource = take reserve(2);
        borrow part as held nll {
            if (flag) {
                set count = balance(held);
                put part -> reserve;
            } else {
                put part -> paid;
                set count = balance(paid);
            }
        }
        return count;
    }
}
'''


@pytest.mark.parametrize(('flag', 'reserve', 'paid'), [(True, 6, 0), (False, 4, 2)])
def test_each_arm_releases_before_ownership_transfer(flag, reserve, paid):
    program = compile_contract(SOURCE)
    verify_program(program)
    output = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert output[0] == {'reserve': reserve, 'paid': paid, 'count': 2}
    assert output[2] == 2
    typed = make_ir(program, version=2)
    assert verify_ir(typed) == program
    rows = typed['types']['functions']['check']
    reads = [row for row in rows if row['opcode'] == 'READ_LOCAL_REF']
    assert len(reads) == 1 and reads[0]['active_borrows'] == [['part', 'shared']]
    assert all(not row['active_borrows'] for row in rows if row['opcode'] == 'PUT_RESOURCE')


def test_branch_rejects_move_before_future_read_in_same_arm():
    source = SOURCE.replace('set count = balance(held);\n                put part -> reserve;',
                            'put part -> reserve;\n                set count = balance(held);')
    with pytest.raises(CompileError, match='while borrowed'):
        compile_contract(source)


@pytest.mark.parametrize(('source', 'message'), [
    (SOURCE.replace('put part -> paid;', 'require(true);'), 'consumed on all continuing branches'),
    (SOURCE.replace('        }\n        return', '            require(balance(held) == 2);\n        }\n        return'),
     'while borrowed'),
])
def test_join_rules_and_fallback_remain_conservative(source, message):
    with pytest.raises(CompileError, match=message):
        compile_contract(source)


def test_native_matrix_fixture_covers_both_borrow_paths():
    import json
    from pathlib import Path
    from forte_lang.native_compat import run_native_matrix

    root = Path(__file__).resolve().parents[1] / 'integrations' / 'fortyx-rust'
    rows = json.loads((root / 'parity-nll-vectors.json').read_text())
    report = run_native_matrix(rows)
    assert report['python_passed'] == 2 and not report['rust_runtime_verified']
    assert rows[0]['expected']['gas_used'] > rows[1]['expected']['gas_used']


@pytest.mark.parametrize('flag', [True, False])
def test_branch_splits_after_borrowed_prefix_and_before_unborrowed_suffix(flag):
    source = SOURCE.replace('if (flag)', 'set count = balance(held); if (flag)')
    source = source.replace('        }\n        return', '            set count = count + 1;\n        }\n        return')
    program = compile_contract(source)
    result = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[2] == 3
    rows = make_ir(program, version=2)['types']['functions']['check']
    assert len([row for row in rows if row['opcode'] == 'BORROW_LOCAL']) == 2
    assert all(not row['active_borrows'] for row in rows if row['opcode'] == 'PUT_RESOURCE')


@pytest.mark.parametrize('flag', [True, False])
def test_if_without_else_only_borrows_on_taken_path(flag):
    source = SOURCE.replace('                put part -> reserve;\n', '').replace(
        ' else {\n                put part -> paid;\n                set count = balance(paid);\n            }',
        '\n            put part -> reserve;')
    program = compile_contract(source)
    result = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[0]['reserve'] == 6
    assert result[2] == (2 if flag else 0)


def test_prefix_local_stays_in_scope_when_borrow_cannot_split():
    source = SOURCE.replace('if (flag)', 'let before = balance(held); if (flag)')
    source = source.replace('set count = balance(held);',
                            'set count = before + balance(held);')
    source = source.replace('                put part -> reserve;\n', '').replace(
        '                put part -> paid;\n', '')
    source = source.replace('        }\n        return', '        }\n        put part -> reserve;\n        return')
    assert compile_contract(source)['functions']['check']['code'][2][0] == 'BORROW_LOCAL'


@pytest.mark.parametrize(('flag', 'count'), [(True, 4), (False, 0)])
def test_bounded_while_only_borrows_during_executed_iterations(flag, count):
    start = SOURCE.index('            if (flag)')
    end = SOURCE.index('\n        }\n        return', start)
    source = SOURCE[:start] + '''
            while (flag && count < 4) limit 3 {
                set count = count + balance(held);
            }
            put part -> reserve;''' + SOURCE[end:]
    program = compile_contract(source)
    result = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[0]['reserve'] == 6 and result[2] == count
    rows = make_ir(program, version=2)['types']['functions']['check']
    assert len([row for row in rows if row['opcode'] == 'BORROW_LOCAL']) == 3
    assert all(not row['active_borrows'] for row in rows if row['opcode'] == 'PUT_RESOURCE')


@pytest.mark.parametrize('flag', [True, False])
def test_predicate_can_read_borrow_before_branch_specific_release(flag):
    source = SOURCE.replace('if (flag)', 'if (balance(held) == 2 && flag)')
    program = compile_contract(source)
    state, _, value, _ = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert state['paid'] == (0 if flag else 2) and value == 2
    rows = make_ir(program, version=2)['types']['functions']['check']
    assert all(not row['active_borrows'] for row in rows if row['opcode'] == 'PUT_RESOURCE')


@pytest.mark.parametrize(('flag', 'count'), [(True, 4), (False, 0)])
def test_borrowed_while_predicate_releases_before_loop_exit(flag, count):
    start = SOURCE.index('            if (flag)')
    end = SOURCE.index('\n        }\n        return', start)
    source = SOURCE[:start] + '''
            while (flag && count < balance(held) * 2) limit 3 {
                set count = count + balance(held);
            }
            put part -> reserve;''' + SOURCE[end:]
    program = compile_contract(source)
    result = execute_contract_result(
        program, {'reserve': 6, 'paid': 0, 'count': 0}, 'check', {'flag': flag},
        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[0]['reserve'] == 6 and result[2] == count
    rows = make_ir(program, version=2)['types']['functions']['check']
    assert len([row for row in rows if row['opcode'] == 'BORROW_LOCAL']) == 6
    assert all(not row['active_borrows'] for row in rows if row['opcode'] == 'PUT_RESOURCE')


def test_event_name_does_not_extend_a_resource_reference_lifetime():
    source = SOURCE.replace('    pub fn check', '    event held();\n    pub fn check')
    source = source.replace('        }\n        return', '            emit held();\n        }\n        return')
    assert compile_contract(source)['events'] == {'held': []}
