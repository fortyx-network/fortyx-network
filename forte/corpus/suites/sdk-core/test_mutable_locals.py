import copy
import json
from pathlib import Path

import pytest

from forte_lang.contract import CompileError, ContractFault, U64_MAX, compile_contract, execute_contract_result, verify_program
from forte_lang.hashing import digest
from forte_lang.ir import make_ir, verify_ir
from forte_lang.native_compat import LOCAL_UPDATE_PROFILE, PATCH_PROFILE, check_native_profile, run_native_matrix
from forte_lang.near import generate

OWNER = 'fort1' + '1' * 40
SAMPLE = Path(__file__).resolve().parents[1] / 'examples/portable_mutable_state.forte'
SOURCE = '''
contract LocalCounter {
    state output: u64 = 0;
    event Count(value: u64);
    helper fn same(cell: ref mut u64, flag: bool) -> ref mut u64 {
        if (flag) { return cell; } else { return cell; }
    }
    pub fn count(base: u64, flag: bool) -> u64 {
        let value = base;
        borrow_mut value as input {
            let result: ref mut u64 = call same(input, flag);
            if (flag) { set result = read(result) + 1; }
            repeat 2 { set result = read(result) + 1; }
        }
        set output = value;
        emit Count(value);
        return value;
    }
}
'''


def execute(source, base, flag, state):
    return execute_contract_result(compile_contract(source), state, 'count',
                                   {'base': base, 'flag': flag},
                                   caller=OWNER, owner=OWNER, block_height=1)


@pytest.mark.parametrize(('flag', 'increment'), [(True, 3), (False, 2)])
def test_mutation_survives_branches_loops_and_borrow_scope(flag, increment):
    writes, _, value, events = execute(SOURCE, 7, flag, {'output': 0})
    assert value == 7 + increment == writes['output']
    assert events == [{'event': 'Count', 'fields': {'value': value}}]
    program = compile_contract(SOURCE)
    assert verify_ir(make_ir(program, version=2)) == program
    assert check_native_profile(program, PATCH_PROFILE)['unsupported_opcodes'] == ['UPDATE_LOCAL']
    assert check_native_profile(program, LOCAL_UPDATE_PROFILE)['opcode_screen_passed']


@pytest.mark.parametrize(('old', 'new', 'message'), [
    ('read(result) + 1', 'value + 1', 'access exclusive local'),
    ('read(result) + 1', 'read(input) + 1', 'read requires a scalar reference'),
    ('borrow_mut value as input', 'let saved: ref u64 = ref value; borrow_mut value as input',
     'live shared reference'),
    ('let result: ref mut u64', 'let leak: ref u64 = ref value; let result: ref mut u64',
     'exclusively borrowed'),
    ('set output = value;', 'set output = read(result);', 'read requires a scalar reference'),
    ('read(result) + 1', 'true', 'assignment type mismatch'),
])
def test_borrow_and_return_conflicts(old, new, message):
    with pytest.raises(CompileError, match=message):
        compile_contract(SOURCE.replace(old, new, 1))


def test_nested_update_overflow_rolls_back():
    state = {'output': 31}
    with pytest.raises(ContractFault, match='overflow'):
        execute(SOURCE.replace('let value = base;', 'set output = 0; let value = base;'),
                U64_MAX - 1, True, state)
    assert state == {'output': 31}


@pytest.mark.parametrize('replacement', [['UPDATE_LOCAL', 'missing'], ['UPDATE_LOCAL', 'base'],
                                         ['UPDATE_LOCAL', 'value', 'extra'], ['UPDATE_LOCAL', []]])
def test_vm_verifier_rejects_invalid_update(replacement):
    program = copy.deepcopy(compile_contract(SOURCE))
    arm = next(inst[1] for inst in program['functions']['count']['code']
               if inst[0] == 'IF' and any(item[0] == 'UPDATE_LOCAL' for item in inst[1]))
    arm[-1] = replacement
    program['code_hash'] = digest({key: value for key, value in program.items() if key != 'code_hash'})
    with pytest.raises(CompileError, match='local update|malformed opcode'):
        verify_program(program)


def test_near_generates_mutable_local_in_lexical_scope():
    source = '''contract Example {
        state count: u64 = 0;
        pub fn update() {
            let total = count;
            borrow_mut total as cell { repeat 2 { set cell = read(cell) + 1; } }
            set count = total;
        }
    }'''
    rust = generate(compile_contract(source))['src/lib.rs']
    assert 'let mut total = self.count;' in rust
    assert 'total = (total).checked_add' in rust


def test_native_reference_fixture_matches_portable_source():
    vectors = json.loads((SAMPLE.parents[1] / 'integrations/fortyx-rust/parity-update-vectors.json').read_text())
    program = compile_contract(SAMPLE.read_text())
    for vector in vectors:
        assert vector['request']['contracts'][vector['request']['address']]['program'] == program
    result = run_native_matrix(vectors, profile=LOCAL_UPDATE_PROFILE)
    assert result['python_passed'] == 2 and not result['rust_runtime_verified']
