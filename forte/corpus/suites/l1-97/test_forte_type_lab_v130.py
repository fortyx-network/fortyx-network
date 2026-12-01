"""Standalone type-lab (not consensus code)."""
import pytest
from fortress.forte_type_lab import Struct, Enum, Type, parse_type, check_value


def test_generic_type_parser():
    t=parse_type('Result< Option<u64>, bool >')
    assert str(t)=='Result<Option<u64>,bool>'
    assert parse_type(str(t))==t


def test_option_result_type_safety():
    assert check_value({'Some': 3},'Option<u64>')
    assert check_value({'None': None},'Option<u64>')
    assert check_value({'Err': False},'Result<u64,bool>')
    assert not check_value({'Ok': True},'Result<u64,bool>')
    assert not check_value({'Some':3,'None':None},'Option<u64>')


def test_struct_enum_generic_nested():
    registry={
        'Envelope':Struct({'payload':'T','present':'bool'},params=('T',)),
        'Status':Enum({'Free':None, 'Locked':'T'},params=('T',)),
    }
    assert check_value({'payload':{'Some':23},'present':True},'Envelope<Option<u64>>',registry)
    assert check_value({'Locked':42},'Status<u64>',registry)
    assert not check_value({'payload':{'Some':-1},'present':True},'Envelope<Option<u64>>',registry)
    assert not check_value({'Free':1},'Status<u64>',registry)


@pytest.mark.parametrize('invalid',['Option<>','Result<u64','u64, bool','a&b','x'*257,'A<'*15+'u64'+'>'*15])
def test_parser_rejects_invalid_type_expressions(invalid):
    with pytest.raises(ValueError):parse_type(invalid)


def test_resource_not_a_copyable_json_value():
    assert not check_value(15,'resource')
    assert not check_value({'Some':15},'Option<resource>')
