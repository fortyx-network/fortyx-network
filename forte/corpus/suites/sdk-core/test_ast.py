from pathlib import Path

import pytest

from forte_lang.ast import parse_source
from forte_lang.contract import CompileError, compile_contract
from forte_lang.source_flow import source_control_flow


def test_syntax_parses_without_name_resolution_or_type_analysis():
    source = '// comment\ncontract Demo { pub fn f() -> u64 { return absent + true * 3; } }'
    tree = parse_source(source)
    nodes = tree['nodes']
    root = nodes[tree['root']]
    function = nodes[root['children'][0]]
    statement = nodes[nodes[function['body']]['children'][0]]
    expression = nodes[statement['children'][0]]
    assert expression['operator'] == '+'
    assert nodes[expression['children'][1]]['operator'] == '*'
    start, end = expression['span']
    assert source[start:end] == 'absent + true * 3'
    with pytest.raises(CompileError, match='unknown identifier'):
        compile_contract(source)


def test_parse_rejects_missing_punctuation_with_source_offset():
    source = 'contract Demo { pub fn f() { return 3 } }'
    with pytest.raises(CompileError, match=f'offset {source.index("}")}'):
        parse_source(source)


def test_standalone_parser_handles_repository_examples():
    examples = Path(__file__).resolve().parents[1] / 'examples'
    parsed = 0
    for path in examples.rglob('*.forte'):
        source = path.read_text()
        try:
            compile_contract(source)
        except CompileError:
            continue
        ast = parse_source(source)
        assert ast['nodes'][ast['root']]['kind'] == 'contract'
        parsed += 1
    assert parsed > 0


def test_flow_has_back_edge_and_path_specific_liveness():
    ast = parse_source('''contract Demo {
        pub fn f(n: u64, flag: bool) -> u64 {
            while (flag) limit 2 { require(n > 0); }
            if (flag) { return n; } else { return 0; }
        }
    }''')
    flow = source_control_flow(ast)['functions'][0]
    by_id = {row['id']: row for row in flow['nodes']}
    loop = by_id[flow['entry']]
    pairs = {edge['kind']: edge['target'] for edge in loop['edges']}
    assert by_id[pairs['body']]['edges'][0]['target'] == loop['id']
    branch = by_id[pairs['exit']]
    yes, no = (by_id[edge['target']] for edge in branch['edges'])
    assert yes['live_in'] == ['n'] and no['live_in'] == []
    assert loop['live_in'] == ['flag', 'n']
