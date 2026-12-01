"""FORTE v1.7: deterministic parallel audit and purpose-bound PQ verification."""
import copy

import pytest

from fortress.core import Reject, create_signed_tx, make_genesis
from fortress.crypto import new_wallet
from fortress.crypto_router import (
    ML, FN1024, verify_for_purpose, sign_for_purpose, compact_proof_plan,
    SignaturePolicyError,
)
from fortress.parallel import execute_transactions, execution_plan
from fortress.forte_contract import compile_contract


def fixture_transactions():
    founder = new_wallet()
    senders = [new_wallet() for _ in range(4)]
    recipients = [new_wallet() for _ in range(4)]
    validators = [new_wallet() for _ in range(4)]
    chain = make_genesis(founder['address'], [
        {'algorithm': v['algorithm'], 'public_key': v['public_key']} for v in validators])
    state = copy.deepcopy(chain['state'])
    for sender in senders:
        state['balances'][sender['address']] = 100
        state['balances'][founder['address']] -= 100
    txs = [create_signed_tx(s, r['address'], 3, 1) for s, r in zip(senders, recipients)]
    return state, txs, senders, recipients


def test_verified_auto_matches_canonical_serial_state():
    state, txs, *_ = fixture_transactions()
    original = copy.deepcopy(state)
    reference, _ = execute_transactions(state, txs, block_height=1, backend='serial')
    verified, details = execute_transactions(state, txs, block_height=1, backend='smart-verified')
    assert verified == reference
    assert details['parity_checked'] is True
    assert len(details['verified_state_root']) == 64
    assert details['verification_mode'] == 'canonical-serial-parity'
    assert state == original


def test_verified_auto_replays_account_conflicts():
    state, txs, senders, recipients = fixture_transactions()
    txs = txs[:2] + [create_signed_tx(senders[0], recipients[2]['address'], 5, 2)] + txs[2:]
    verified, details = execute_transactions(state, txs, block_height=1, backend='smart-verified')
    serial, _ = execute_transactions(state, txs, block_height=1, backend='serial')
    assert verified == serial
    assert details['parity_checked']
    assert details['wave_count'] >= 2


def test_verified_auto_rejects_invalid_block_atomically():
    state, txs, senders, recipients = fixture_transactions()
    before = copy.deepcopy(state)
    txs.append(create_signed_tx(senders[0], recipients[1]['address'], 2, 1))  # replayed nonce
    with pytest.raises(Reject):
        execute_transactions(state, txs, block_height=1, backend='smart-verified')
    assert state == before


def test_verified_auto_detects_divergent_parallel_result(monkeypatch):
    import fortress.parallel as module
    state, txs, *_ = fixture_transactions()
    before = copy.deepcopy(state)
    original = module.execute_transactions

    def simulated_fault(state, txs, *, block_height, workers=4, backend='thread'):
        result, details = original(state, txs, block_height=block_height, workers=workers, backend=backend)
        if backend == 'smart':
            result['balances'][txs[0]['sender']] += 1  # faulty worker merge
        return result, details

    monkeypatch.setattr(module, 'execute_transactions', simulated_fault)
    with pytest.raises(Reject, match='differs from canonical serial'):
        original(state, txs, block_height=1, backend='smart-verified')
    assert state == before


def test_missing_contract_snapshot_never_assumes_independence():
    state, txs, senders, recipients = fixture_transactions()
    txs[0] = create_signed_tx(senders[0], recipients[0]['address'], 0, 1,
                             kind='call_contract', policy={'function': 'withdraw', 'args': {}, 'gas_limit': 128})
    without_state = execution_plan(txs, state=None)
    assert without_state['requires_contract_state_snapshot'] is True
    assert without_state['parallel_execution_authorized'] is False
    # The legacy planning hint is not an execution authorization. Explicit
    # strict analysis must serialize when the call graph is unknown.
    strict = execution_plan(txs, state=None, strict_missing_state=True)
    assert strict['peak_parallel'] == 1
    assert strict['parallel_execution_authorized'] is False


def test_offchain_pq_attestation_is_valid_and_purpose_bound():
    pq = new_wallet(ML)
    content = b'compact-proof-metadata:012345'
    signed = sign_for_purpose({ML:pq}, 'compact_proof', content, expected_signer=pq['address'])
    assert verify_for_purpose(signed, 'compact_proof', content, expected_signer=pq['address'])
    assert not verify_for_purpose(signed, 'transfer', content, expected_signer=pq['address'])
    assert not verify_for_purpose(signed, 'compact_proof', content + b'x', expected_signer=pq['address'])
    assert not verify_for_purpose(signed, 'compact_proof', content, expected_signer='fort1' + '0'*40)
    assert not verify_for_purpose(signed, 'bad-purpose', content, expected_signer=pq['address'])
    assert not verify_for_purpose(signed, 'compact_proof', b'', expected_signer=pq['address'])
    for changed in (
        {'domain':'FORTRESS/WRONG'}, {'algorithm':FN1024}, {'signature':'deadbeef'},
        {'purpose':'transfer'}, {'public_key':'bad'}, {'unexpected':'field'},
    ):
        corrupted = {**signed, **changed}
        assert not verify_for_purpose(corrupted, 'compact_proof', content,
                                      expected_signer=pq['address'])
    assert compact_proof_plan(strict_compact=True)['current_algorithm'] is None


def test_dual_verified_cross_shard_parallel_matches_reference():
    state, txs, *_ = fixture_transactions()
    reference, _ = execute_transactions(state, txs, block_height=1, backend='serial')
    candidate, plan = execute_transactions(state, txs, block_height=1,
                                           backend='dual-verified', workers=8)
    assert candidate == reference
    assert plan['parity_checked']
    assert plan['selected_runtime_backend'] == 'dual-thread'
    assert plan['peak_parallel'] >= 2


def test_verified_auto_uses_real_pq_concurrent_backend():
    from fortress.crypto_router import ML
    state, _, _, recipients = fixture_transactions()
    owners = [new_wallet(ML) for _ in range(4)]
    for owner in owners:
        state['balances'][owner['address']] = 100
    txs = [create_signed_tx(owner, recipient['address'], 3, 1)
           for owner, recipient in zip(owners, recipients)]
    result, plan = execute_transactions(state, txs, block_height=1,
                                        backend='smart-verified', workers=4)
    baseline, _ = execute_transactions(state, txs, block_height=1, backend='serial')
    assert result == baseline
    assert plan['selected_runtime_backend'] == 'thread'
    assert plan['parity_checked']
