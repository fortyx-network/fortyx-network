import pytest

from forte_lang.contract import CompileError, compile_contract, execute_contract_result, verify_program
from forte_lang.hashing import digest

ADDR = 'fort1' + '1' * 40
SOURCE = '''
contract Vault {
    state reserve: resource = 9;
    state paid: resource = 0;
    state seen: u64 = 0;
    helper fn inspect(r: ref resource) -> u64 {
        return balance(r);
    }
    helper fn relay(r: ref resource) -> u64 {
        let size = call inspect(r);
        return size;
    }
    helper fn settle(r: resource) { put r -> paid; }
    pub fn pay() -> u64 {
        let payment: resource = take reserve(3);
        borrow payment as shared {
            borrow shared as again {
                let size = call relay(again);
                set seen = size;
            }
        }
        call settle(payment);
        return seen;
    }
}
'''


def test_shared_borrow_can_pass_through_helpers_and_release():
    program = compile_contract(SOURCE)
    verify_program(program)
    storage, _, result, _ = execute_contract_result(program,
        {'reserve': 9, 'paid': 0, 'seen': 0}, 'pay', {}, caller=ADDR, owner=ADDR, block_height=1)
    assert result == 3
    assert storage == {'reserve': 6, 'paid': 3, 'seen': 3}


@pytest.mark.parametrize(('old', 'new', 'message'), [
    ('let size = call relay(again);', 'let payment2: resource = move payment; let size = 0;', 'while borrowed'),
    ('let size = call relay(again);', 'put payment -> paid; let size = 0;', 'while borrowed'),
    ('let size = call relay(again);', 'call settle(payment); let size = 0;', 'while borrowed'),
    ('let size = call relay(again);', 'let size = call relay(payment);', 'borrowed resource alias'),
    ('call settle(payment);', 'call settle(payment); borrow payment as gone {}', 'requires a live resource'),
    ('return seen;', 'return balance(shared);', 'requires a resource state field or borrowed alias'),
    ('borrow payment as shared', 'borrow_mut payment as shared', 'requires a live resource or shared alias'),
    ('return balance(r);', 'return r;', 'cannot be copied'),
])
def test_borrow_safety(old, new, message):
    with pytest.raises(CompileError, match=message):
        compile_contract(SOURCE.replace(old, new))


def test_verifier_checks_borrowed_balance_slot():
    artifact = compile_contract(SOURCE)
    from forte_lang.contract import _flatten_code

    code = artifact['functions']['pay']['code']
    read = next(inst for inst in _flatten_code(code) if inst[0] == 'READ_LOCAL_REF')
    read[1] = 'unknown'
    artifact['code_hash'] = digest({k: v for k, v in artifact.items() if k != 'code_hash'})
    with pytest.raises(CompileError, match='live resource slot'):
        verify_program(artifact)


EXCLUSIVE = '''
contract C {
    state reserve: resource = 9;
    state paid: resource = 0;
    pub fn pay(qty: u64) -> u64 {
        let payment: resource = take reserve(3);
        borrow_mut payment as writable {
            drain writable -> paid(qty);
        }
        put payment -> reserve;
        return balance(paid);
    }
}
'''


@pytest.mark.parametrize('qty', [0, 1, 3])
def test_exclusive_borrow_preserves_conservation(qty):
    storage, _, value, _ = execute_contract_result(compile_contract(EXCLUSIVE),
        {'reserve': 9, 'paid': 0}, 'pay', {'qty': qty}, caller=ADDR, owner=ADDR, block_height=1)
    assert storage == {'reserve': 9 - qty, 'paid': qty} and value == qty


def test_exclusive_conflicts_and_runtime_failure():
    from forte_lang.contract import ContractFault

    for replacement, error in [
        ('borrow payment as shared { require(balance(shared) == 3); }', 'conflicting local'),
        ('put payment -> paid;', 'while borrowed'),
    ]:
        with pytest.raises(CompileError, match=error):
            compile_contract(EXCLUSIVE.replace('drain writable -> paid(qty);', replacement))
    with pytest.raises(CompileError, match='exclusive resource alias'):
        compile_contract(EXCLUSIVE.replace('borrow_mut payment', 'borrow payment'))
    initial = {'reserve': 9, 'paid': 0}
    with pytest.raises(ContractFault, match='resource drain'):
        execute_contract_result(compile_contract(EXCLUSIVE), initial, 'pay', {'qty': 4},
                                caller=ADDR, owner=ADDR, block_height=1)
    assert initial == {'reserve': 9, 'paid': 0}


def test_verifier_checks_exclusive_scope():
    from forte_lang.contract import _flatten_code, analyze_effects

    artifact = compile_contract(EXCLUSIVE)
    method = artifact['functions']['pay']
    scope = next(inst for inst in _flatten_code(method['code']) if inst[0] == 'BORROW_LOCAL')
    scope[3] = 'shared'
    method['effects'] = analyze_effects(method['code'])
    artifact['code_hash'] = digest({k: v for k, v in artifact.items() if k != 'code_hash'})
    with pytest.raises(CompileError, match='invalid exclusive resource drain'):
        verify_program(artifact)


def test_seeded_drain_matches_reference_arithmetic():
    from random import Random
    from forte_lang.contract import ContractFault

    rng = Random(1700)
    program = compile_contract(EXCLUSIVE)
    for _ in range(96):
        reserve = rng.randrange(3, 1000)
        paid = rng.choice([rng.randrange(20), 2**64 - 1 - rng.randrange(4)])
        qty = rng.randrange(6)
        initial = {'reserve': reserve, 'paid': paid}
        kwargs = dict(caller=ADDR, owner=ADDR, block_height=1)
        if qty > 3 or paid + qty >= 2**64:
            with pytest.raises(ContractFault, match='resource drain'):
                execute_contract_result(program, initial, 'pay', {'qty': qty}, **kwargs)
        else:
            final, _, value, _ = execute_contract_result(program, initial, 'pay', {'qty': qty}, **kwargs)
            assert final == {'reserve': reserve - qty, 'paid': paid + qty}
            assert value == paid + qty
        assert initial == {'reserve': reserve, 'paid': paid}
