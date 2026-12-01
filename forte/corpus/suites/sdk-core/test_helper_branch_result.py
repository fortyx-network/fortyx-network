import pytest

from forte_lang.contract import CompileError, compile_contract, execute_contract_result, verify_program
from forte_lang.hashing import digest

ADDRESS = 'fort1' + '1' * 40
CONTEXT = dict(caller=ADDRESS, owner=ADDRESS, block_height=1)
SOURCE = '''
contract Vault {
    state reserve: resource = 10;
    state paid: resource = 0;
    helper fn choose(a: resource, b: resource, first: bool) -> resource {
        if (first) {
            put b -> reserve;
            return a;
        } else {
            put a -> reserve;
            return b;
        }
    }
    pub fn pay(first: bool) -> u64 {
        let a: resource = take reserve(2);
        let b: resource = take reserve(3);
        let selected: resource = call choose(a, b, first);
        put selected -> paid;
        return balance(paid);
    }
}
'''


@pytest.mark.parametrize(('first', 'paid'), [(True, 2), (False, 3)])
def test_chosen_resource_remains_linear(first, paid):
    artifact = compile_contract(SOURCE)
    verify_program(artifact)
    final, _, value, _ = execute_contract_result(
        artifact, {'reserve': 10, 'paid': 0}, 'pay', {'first': first}, **CONTEXT)
    assert final == {'reserve': 10 - paid, 'paid': paid}
    assert value == paid


@pytest.mark.parametrize(('old', 'new', 'error'), [
    ('put b -> reserve;', 'require(first);', 'other resources must be consumed'),
    ('return b;', 'return a;', 'return a live resource'),
    ('return b;', 'put b -> reserve;', 'occur in both arms'),
    ('        }\n    }\n    pub', '        }\n        require(first);\n    }\n    pub', 'unreachable statement'),
])
def test_source_rejects_invalid_branch_returns(old, new, error):
    with pytest.raises(CompileError, match=error):
        compile_contract(SOURCE.replace(old, new))


def test_bytecode_rejects_export_from_consumed_resource_slot():
    artifact = compile_contract(SOURCE)
    join = next(inst for inst in artifact['functions']['pay']['code'] if inst[0] == 'IF_RESULT')
    join[3][2] = join[1][0][1]
    artifact['code_hash'] = digest({k: v for k, v in artifact.items() if k != 'code_hash'})
    with pytest.raises(CompileError, match='invalid or consumed branch result'):
        verify_program(artifact)


def test_branch_local_acquisition_can_be_exported_through_nested_branch():
    source = '''
    contract C {
        state a: resource = 9;
        state b: resource = 0;
        helper fn acquire(x: bool, y: bool) -> resource {
            if (x) {
                if (y) { let p: resource = take a(1); return p; }
                else { let p: resource = take a(2); return p; }
            } else { let p: resource = take a(3); return p; }
        }
        pub fn run(x: bool, y: bool) {
            let p: resource = call acquire(x, y);
            put p -> b;
        }
    }
    '''
    artifact = compile_contract(source)
    for x, y, paid in [(True, True, 1), (True, False, 2), (False, False, 3)]:
        final, *_ = execute_contract_result(
            artifact, {'a': 9, 'b': 0}, 'run', {'x': x, 'y': y}, **CONTEXT)
        assert final == {'a': 9 - paid, 'b': paid}


def test_scalar_result_is_lazy_and_portable():
    from forte_lang.backends import build_target
    from forte_lang.ir import make_ir

    source = '''
    contract C {
        state value: u64 = 0;
        helper fn choose(n: u64) -> u64 {
            if (n == 0) { return 7; } else { return 10 / n; }
        }
        pub fn run(n: u64) { let result = call choose(n); set value = result; }
    }
    '''
    artifact = compile_contract(source)
    for n, expected in [(0, 7), (2, 5)]:
        out, *_ = execute_contract_result(artifact, {'value': 0}, 'run', {'n': n}, **CONTEXT)
        assert out == {'value': expected}
    ir = make_ir(artifact)
    for chain in ('ethereum', 'hyperevm', 'solana', 'near'):
        assert build_target(ir, chain)['target'] == chain
