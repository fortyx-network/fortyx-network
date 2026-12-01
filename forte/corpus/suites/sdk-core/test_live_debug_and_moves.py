import io
from copy import deepcopy

import pytest

from forte_lang.cli import main
from forte_lang.contract import (
    CompileError, compile_contract, execute_contract_result, verify_program,
)
from forte_lang.debugger import LiveDebugSession, debug_run, replay_trace
from forte_lang.hashing import digest

ADDR = 'fort1' + '1' * 40
CONTEXT = {'caller': ADDR, 'owner': ADDR}
SOURCE = '''
contract Vault {
  state a: resource = 10;
  state b: resource = 0;
  pub fn transfer(flag: bool) -> u64 {
    let qty = 1 + 2;
    let first: resource = take a(qty);
    if (flag && qty > 0) {
      let second: resource = move first;
      let third: resource = move second;
      put third -> b;
    } else {
      put first -> a;
    }
    return balance(b);
  }
}
'''


@pytest.mark.parametrize('flag, expected', [(True, 3), (False, 0)])
def test_branch_resource_move_and_resume(flag, expected):
    program = compile_contract(SOURCE)
    verify_program(program)
    storage = {'a': 10, 'b': 0}
    session = LiveDebugSession(program, 'transfer', {'flag': flag},
                               storage=storage, max_trace=2, **CONTEXT)
    assert session.snapshot['gas_used'] == 0
    assert session.step()['stack'] == (1,)
    paused = session.resume(breakpoints=[(5,)], max_instructions=1)
    assert paused['gas_used'] == 2
    paused['storage']['a'] = 999
    program['state'].clear()
    assert session.snapshot['storage']['a'] == 10
    result = session.resume(max_instructions=2048)['result']
    assert result['final_storage'] == {'a': 10 - expected, 'b': expected}
    assert result['return_value'] == expected
    assert result['trace_truncated']
    offline = debug_run(SOURCE, 'transfer', {'flag': flag}, max_steps=2, **CONTEXT)
    assert result == offline
    assert replay_trace(result)['steps'] == result['trace']
    assert storage == {'a': 10, 'b': 0}


def test_nested_breakpoint_stops_before_store_and_cancel_discards_changes():
    program = compile_contract(SOURCE)
    fn = program['functions']['transfer']['code']
    branch = next(index for index, inst in enumerate(fn) if inst[0] == 'IF')
    pc = (branch, 1, 0)
    session = LiveDebugSession(program, 'transfer', {'flag': True}, **CONTEXT)
    assert session.resume(breakpoints=[pc])['pc'] == pc
    assert session.snapshot['opcode'] == 'PUT_RESOURCE'
    assert session.snapshot['storage'] == {'a': 7, 'b': 0}
    assert session.step()['storage'] == {'a': 7, 'b': 3}
    assert session.close()['status'] == 'cancelled'
    assert 'final_storage' not in session.step()['result']


def test_gas_limit_and_runtime_error_roll_back():
    program = compile_contract('contract C { pub fn f(x: u64) -> u64 { return x + 1; } }')
    assert LiveDebugSession(program, 'f', {'x': 2**64-2}, **CONTEXT).resume()[
        'result']['return_value'] == 2**64-1
    session = LiveDebugSession(program, 'f', {'x': 2**64-1}, **CONTEXT)
    fault = session.resume()
    assert fault['last_instruction_pc'] == (2,)
    assert 'overflow' in fault['result']['error']
    assert fault['result']['rollback']
    limited = LiveDebugSession(program, 'f', {'x': 1}, gas_limit=1, **CONTEXT)
    assert limited.resume()['result']['error'] == 'execution gas exceeded'


@pytest.mark.parametrize('replacement, match', [
    ('put first -> b;', 'already moved'),
    ('let again: resource = move first; put third -> b;', 'already moved'),
    ('', 'lexical scope'),
])
def test_reject_invalid_move_paths(replacement, match):
    with pytest.raises(CompileError, match=match):
        compile_contract(SOURCE.replace('put third -> b;', replacement))


def test_bytecode_rejects_moved_resource_outside_lexical_scope():
    program = compile_contract(SOURCE)
    code = program['functions']['transfer']['code']
    program['functions']['transfer']['code'] = [
        ['PUSH_BOOL', True], ['IF', code[:6], deepcopy(code[:6])],
        ['PUT_RESOURCE', 'first', 'b'], ['PUSH_UINT', 0], ['RETURN'],
    ]
    program['code_hash'] = digest({k: v for k, v in program.items() if k != 'code_hash'})
    with pytest.raises(CompileError, match='lexical scope'):
        verify_program(program)


def test_bytecode_rejects_statement_in_short_circuit_expression():
    program = compile_contract(SOURCE)
    code = program['functions']['transfer']['code']
    short_circuit = next(inst for inst in code if inst[0] == 'SC_AND')
    short_circuit[1][:0] = [['PUT_RESOURCE', 'first', 'b']]
    program['code_hash'] = digest({k: v for k, v in program.items() if k != 'code_hash'})
    with pytest.raises(CompileError, match='statement forbidden'):
        verify_program(program)


def test_branch_local_can_be_redeclared_after_branch():
    program = compile_contract('''contract C {
        state a: resource = 3;
        pub fn f(flag: bool) -> u64 {
            if (flag) { let x = 2; require(x == 2); }
            let x: resource = take a(1); put x -> a;
            return balance(a);
        }
    }''')
    assert execute_contract_result(program, {'a': 3}, 'f', {'flag': True},
                                   block_height=1, **CONTEXT)[2] == 3


def test_type_diagnostic_points_at_operator():
    source = SOURCE.replace('1 + 2', '1 + true')
    with pytest.raises(CompileError, match=rf'at offset {source.index("+")}'):
        compile_contract(source)


def test_debug_cli(tmp_path, monkeypatch, capsys):
    source = tmp_path / 'vault.forte'
    source.write_text(SOURCE)
    monkeypatch.setattr('sys.stdin', io.StringIO('break 2\ncontinue\nstep\ncontinue\n'))
    assert main(['debug', str(source), '--function', 'transfer',
                 '--args', '{"flag": true}']) == 0
    assert '"opcode": "ADD"' in capsys.readouterr().out


def test_lsp_uses_canonical_type_of_identifier_expression():
    from forte_lang.lsp import workspace_completion, workspace_hover

    source = 'contract C { pub fn f(x: u64) -> u64 {\nlet y = x + 1;\nreturn y;\n} }'
    uri = 'file:///forte.forte'
    position = {'line': 2, 'character': 7}
    entries = workspace_completion({uri: source}, uri, position)
    assert next(item['detail'] for item in entries if item['label'] == 'y') == 'u64'
    assert '`u64`' in workspace_hover({uri: source}, uri, position)['contents']['value']


def test_studio_debug_session_is_closed_by_token():
    from forte_lang.studio import StudioDebugSessions

    studio = StudioDebugSessions()
    state = studio.evaluate({'action': 'debug-start', 'source': SOURCE,
                             'method': 'transfer', 'args': '{"flag":true}'})
    token = state['session']
    assert state['status'] == 'paused'
    with pytest.raises(ValueError, match='expired'):
        studio.evaluate({'action': 'debug-step', 'session': 'unknown'})
    assert studio.evaluate({'action': 'debug-step', 'session': token})['gas_used'] == 1
    assert studio.evaluate({'action': 'debug-close', 'session': token})['status'] == 'cancelled'
    with pytest.raises(ValueError, match='closed'):
        studio.evaluate({'action': 'debug-step', 'session': token})


def test_ai_proposal_cli_reads_key_from_environment(tmp_path, monkeypatch, capsys):
    source = tmp_path / 'vault.forte'
    source.write_text(SOURCE)
    argv = ['ai-propose', str(source), '--instruction', 'Refactor the contract']
    monkeypatch.delenv('OPENAI_API_KEY', raising=False)
    assert main(argv) == 1
    assert 'OPENAI_API_KEY' in capsys.readouterr().err

    def fake_proposal(body, instruction, *, api_key, model):
        assert body == SOURCE
        assert api_key == 'test-only-key'
        assert instruction == 'Refactor the contract'
        assert model == 'gpt-4.1-mini'
        return {'validation': {'candidate_compiles': True}, 'applied': False}

    monkeypatch.setenv('OPENAI_API_KEY', 'test-only-key')
    monkeypatch.setattr('forte_lang.ai_developer.propose_with_openai', fake_proposal)
    assert main(argv) == 0
    assert 'test-only-key' not in capsys.readouterr().out


def test_resource_move_lowers_to_same_verified_bytecode_as_single_binding():
    same = SOURCE.replace('let second: resource = move first;', '').replace(
        'let third: resource = move second;', '').replace('put third -> b;', 'put first -> b;')
    assert compile_contract(SOURCE) == compile_contract(same)


def test_active_resource_move_alias_blocks_invoke():
    target = '"' + ADDR + '"'
    source = SOURCE.replace('put third -> b;', f'invoke {target}.call(); put third -> b;')
    with pytest.raises(CompileError, match='invoke forbidden with live linear resource'):
        compile_contract(source)


@pytest.mark.parametrize('body', [
    'state q: u64 = {number};',
    'pub fn f() -> u64 {{ return {number}; }}',
])
def test_huge_integer_preserves_compiler_diagnostic(body):
    number = '9' * 5000
    source = 'contract C { ' + body.format(number=number) + ' }'
    with pytest.raises(CompileError, match=f'u64 literal overflow at offset {source.index(number)}'):
        compile_contract(source)


def test_leading_zero_literal_preserves_old_value():
    source = 'contract C { state q: u64 = ' + '0' * 5000 + '1; pub fn read() -> u64 { return q; } }'
    assert compile_contract(source)['state']['q']['initial'] == 1
