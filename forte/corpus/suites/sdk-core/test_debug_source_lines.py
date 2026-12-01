from forte_lang.contract import compile_contract
from forte_lang.debugger import LiveDebugSession, compile_debug_source

ADDRESS = 'fort1' + '1' * 40
SOURCE = """contract C {
    state count: u64 = 0;
    invariant (count < 3);
    helper fn add(x: u64) -> u64 {
        return x + 1;
    }
    pub fn run() {
        while (count < 2) limit 3 {
            let next = call add(count);
            set count = next;
        }
    }
}
"""


def test_source_map_keeps_hash_and_tracks_repeated_helper_instructions():
    program, locations = compile_debug_source(SOURCE, 'run')
    assert program == compile_contract(SOURCE)
    assert len([loc for loc in locations.values() if loc[0] == 5 and loc[2]]) == 3
    session = LiveDebugSession(program, 'run', {}, caller=ADDRESS, owner=ADDRESS,
                               source_map=locations)
    first = session.resume(source_lines=[5])
    assert first['source'] == {'line': 5, 'column': 9}
    assert first['storage']['count'] == 0
    second = session.resume(source_lines=[5])
    assert second['source'] == first['source']
    assert second['pc'] != first['pc']
    assert second['storage']['count'] == 1
    invariant = session.resume(source_lines=[3])
    assert invariant['source']['line'] == 3
    assert invariant['phase'] == 'invariant'
    assert session.resume()['result']['final_storage'] == {'count': 2}


def test_runtime_failure_points_back_to_source_statement():
    source = SOURCE.replace('count < 3', 'count < 2')
    program, locations = compile_debug_source(source, 'run')
    session = LiveDebugSession(program, 'run', {}, caller=ADDRESS, owner=ADDRESS,
                               source_map=locations)
    failed = session.resume()
    assert failed['status'] == 'failed'
    assert failed['source']['line'] == 3
    assert failed['result']['rollback']
