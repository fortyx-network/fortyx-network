from forte_lang.contract import compile_contract
from forte_lang.control_flow import build_control_flow


def test_graph_edges_include_short_circuit_and_borrow_scope():
    code = compile_contract("""
    contract C {
      state coins: resource = 5;
      pub fn spend(flag: bool) -> u64 {
        let item: resource = take coins(1);
        borrow item as held {
          if (flag && balance(held) == 1) { require(true); }
        }
        put item -> coins;
        return balance(coins);
      }
    }""")
    cfg = build_control_flow(code)
    graph = cfg['functions']['spend']
    nodes = {node['pc']: node for node in graph['nodes']}
    assert cfg['code_hash'] == code['code_hash']
    assert graph['entry'] in nodes
    for node in nodes.values():
        for edge in node['edges']:
            assert edge['target'] is None or edge['target'] in nodes
        if node['opcode'] == 'RETURN':
            assert node['edges'] == [{'kind': 'return', 'target': None}]
    assert {edge['kind'] for node in nodes.values() for edge in node['edges']} >= {
        'true', 'false', 'evaluate', 'skip', 'borrow', 'return',
    }
