from fortress.forte_contract import compile_contract,execute_contract_result,CompileError
import pytest
ALICE='fort1'+'a'*40

def test_two_nested_shared_reads_are_permitted():
    src='''contract C {state a: u64 = 7;
        pub view fn read()->u64 {borrow a {borrow a {require(a == 7);} } return a;}}
    '''
    program=compile_contract(src)
    out=execute_contract_result(program,{'a':7},'read',{},caller=ALICE,owner=ALICE,block_height=1)
    assert out[2]==7

def test_mutable_conflicts_with_nested_shared_in_either_order():
    for blocks in ('borrow a { borrow_mut a {set a=3;} }',
                   'borrow_mut a { borrow a {require(a==1);} }',
                   'borrow a {borrow a {set a=3;} }'):
        with pytest.raises(CompileError):
            compile_contract('contract C { state a: u64 = 1; pub fn f() {'+blocks+'} }')
