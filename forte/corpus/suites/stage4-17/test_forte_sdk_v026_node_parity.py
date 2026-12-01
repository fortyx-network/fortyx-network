"""Offline SDK / legacy consensus VM / optional Rust node-call parity."""
import json
import os
import subprocess
from pathlib import Path

import pytest
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools/forte-sdk/src"))
sys.path.insert(0, str(ROOT))
from forte_lang.contract import compile_contract  # noqa: E402
from forte_lang.network import execute_network  # noqa: E402
from fortress.forte_contract import execute_contract_result  # noqa: E402
OWNER = 'fort1' + '1' * 40
CONTRACT = 'fort1' + '2' * 40


def fixture(args):
    program = compile_contract((ROOT / 'tools/forte-sdk/examples/portable_counter.forte').read_text())
    return {'contracts': {CONTRACT: {'program': program, 'owner': OWNER,
                                    'storage': {'count': 0, 'paused': False}}},
            'address': CONTRACT, 'function': 'increment', 'args': args,
            'caller': OWNER, 'block_height': 1, 'gas_limit': 2048}


@pytest.mark.parametrize('args', [{'by': 5, 'guarded': True}, {'by': 0, 'guarded': False}])
def test_python_sdk_and_consensus_vm_agree(args):
    request = fixture(args)
    result = execute_network(request)
    state, gas, value, events = execute_contract_result(
        request['contracts'][CONTRACT]['program'], request['contracts'][CONTRACT]['storage'],
        request['function'], request['args'], caller=OWNER, owner=OWNER, block_height=1,
        gas_limit=2048,
    )
    assert result['writes'][CONTRACT] == state
    assert result['gas_used'] == gas
    assert result['return_value'] == value
    assert result['events'] == events


@pytest.mark.parametrize('args', [{'by': 5, 'guarded': True}, {'by': 0, 'guarded': False}])
def test_rust_consensus_call_matches_sdk_when_built(args):
    binary = os.getenv('FORTYX_RUST_CORE_CLI')
    if not binary:
        pytest.skip('set FORTYX_RUST_CORE_CLI to a built fortress-core-cli')
    request = fixture(args)
    expected = execute_network(request)
    proc = subprocess.run([binary, 'forte-call'], input=json.dumps(request), text=True,
                          capture_output=True, timeout=20)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(proc.stdout)
    assert result['ok'] is True
    assert result['contracts'][CONTRACT]['storage'] == expected['writes'][CONTRACT]
    for field in ('gas_used', 'return_value', 'events'):
        assert result[field] == expected[field]
