import pytest

from forte_lang.contract import CompileError, compile_contract, execute_contract_result, verify_program
from forte_lang.ir import make_ir

ADDRESS = 'fort1' + '1' * 40
SOURCE = '''
contract Example {
    state total: resource = 6;
    state count: u64 = 0;
    helper fn same(x: ref resource) -> ref resource { return x; }
    pub fn check(flag: bool) -> u64 {
        let part: resource = take total(2);
        borrow part as held nll {
            let returned: ref resource = call same(held);
            if (flag) { set count = balance(returned); }
            else { repeat 2 { set count = balance(returned) + 1; } }
            put part -> total;
        }
        return count;
    }
}
'''


@pytest.mark.parametrize(('flag', 'expected'), [(True, 2), (False, 3)])
def test_borrow_shortens_after_last_use_in_all_branches(flag, expected):
    program = compile_contract(SOURCE)
    verify_program(program)
    result = execute_contract_result(program, {'total': 6, 'count': 0}, 'check', {'flag': flag},
                                     caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert result[0] == {'total': 6, 'count': expected}
    assert result[2] == expected
    rows = make_ir(program, version=2)['types']['functions']['check']
    read = next(row for row in rows if row['opcode'] == 'READ_LOCAL_REF')
    put = next(row for row in rows if row['opcode'] == 'PUT_RESOURCE')
    assert read['active_borrows']
    assert put['active_borrows'] == []


def test_later_use_and_original_lexical_borrow_still_block_moves():
    later = SOURCE.replace('put part -> total;', 'put part -> total; set count = balance(returned);')
    with pytest.raises(CompileError, match='while borrowed'):
        compile_contract(later)
    with pytest.raises(CompileError, match='while borrowed'):
        compile_contract(SOURCE.replace(' nll', ''))
    only_in_other_arm = SOURCE.replace('if (flag) { set count = balance(returned); }',
                                      'if (flag) { put part -> total; }')
    with pytest.raises(CompileError, match='while borrowed'):
        compile_contract(only_in_other_arm)


def test_prefix_scalars_do_not_escape_verified_borrow_block():
    changed = SOURCE.replace('if (flag)', 'let cached = balance(returned); if (flag)')
    changed = changed.replace('put part -> total;', 'put part -> total; set count = cached;')
    with pytest.raises(CompileError, match='unknown identifier/literal cached'):
        compile_contract(changed)


def test_exclusive_borrow_ends_before_owned_resource_consumption():
    source = SOURCE.replace('borrow part', 'borrow_mut part')
    a = source.index('            let returned')
    b = source.index('            put part', a)
    source = source[:a] + '            drain held -> total(1);\n' + source[b:]
    program = compile_contract(source)
    final, *_ = execute_contract_result(program, {'total': 6, 'count': 0}, 'check', {'flag': True},
                                        caller=ADDRESS, owner=ADDRESS, block_height=1)
    assert final == {'total': 6, 'count': 0}
