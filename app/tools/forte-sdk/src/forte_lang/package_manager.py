"""Local, content-addressed packages, verified using canonical v0.3.1 compiler."""
import hashlib, json, re
from pathlib import Path
from .contract import compile_contract, verify_program
from .hashing import digest

def inspect_source(src):
    program=compile_contract(src.decode('utf8'))
    verify_program(program)
    return program['name'], digest(program)

def install(source_path, store):
    src=Path(source_path).read_bytes()
    if len(src)>1024*1024: raise ValueError('package too large')
    name,code_hash=inspect_source(src)
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}',name): raise ValueError('unsafe package name')
    checksum=hashlib.sha256(src).hexdigest()
    target=Path(store)/name/checksum
    target.mkdir(parents=True,exist_ok=True)
    (target/'contract.forte').write_bytes(src)
    meta={'name':name,'sha256':checksum,'program_hash':code_hash}
    (target/'manifest.json').write_text(json.dumps(meta,sort_keys=True),encoding='utf8')
    return meta

def verify(store,name,checksum):
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,63}',name) or not re.fullmatch(r'[0-9a-f]{64}',checksum):raise ValueError('invalid package identifier')
    target=Path(store)/name/checksum
    src=(target/'contract.forte').read_bytes()
    meta=json.loads((target/'manifest.json').read_text())
    actual_name,actual_hash=inspect_source(src)
    return (hashlib.sha256(src).hexdigest()==checksum and meta=={'name':name,'sha256':checksum,'program_hash':actual_hash} and actual_name==name)
