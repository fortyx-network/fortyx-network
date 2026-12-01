"""Conservative FORTE -> NEAR SDK Rust source generator (not a Wasm compiler)."""
from __future__ import annotations
import json
import re
from importlib.resources import files
from pathlib import Path

from .contract import CompileError, verify_program

class NearUnsupported(ValueError):
    pass

def ident(name):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name) or name in {'_','abstract','become','box','break','continue','do','extern','final','gen','macro','override','priv','try','typeof','union','unsafe','unsized','virtual','yield','self','Self','crate','super','mod','fn','type','struct','impl','use','pub','let','mut','ref','move','where','async','await','loop','match','if','else','true','false','return','const','static','enum','trait','for','while','in','as','dyn'}:
        raise NearUnsupported(f'unsupported Rust identifier: {name!r}')
    return name

def rust_type(t):
    if t not in ('u64','bool'):
        raise NearUnsupported(f'NEAR backend only supports u64/bool, got {t}')
    return t

def generate(program: dict) -> dict[str,str]:
    try:
        verify_program(program)
    except CompileError as error:
        raise NearUnsupported(str(error)) from error
    if program.get("invariants") or program.get("events") or program["version"] >= 4:
        raise NearUnsupported("NEAR source profile does not support invariants, events or FORTYX policies")
    if any(fn.get("mode") == "view" or fn.get("return_type") is not None
           for fn in program["functions"].values()):
        raise NearUnsupported("NEAR source profile does not support views or typed returns")
    fields=program['state']; funcs=program['functions']; name=ident(program['name'])
    for key, val in fields.items():
        ident(key); rust_type(val['type'])
        if key == 'owner_id': raise NearUnsupported('reserved NEAR state name: owner_id')
    if 'new' in funcs or 'get_owner' in funcs: raise NearUnsupported('reserved NEAR method name')
    if name in {'AccountId', 'Self'}: raise NearUnsupported('reserved NEAR contract name')
    for fn in funcs:
        if fn in fields: raise NearUnsupported('method name collides with state field')
    lines=['use near_sdk::{near, env, AccountId, PanicOnDefault};', '', '#[derive(PanicOnDefault)]', '#[near(contract_state)]', f'pub struct {name} {{', '    owner_id: AccountId,']
    for key,val in fields.items(): lines.append(f'    pub {key}: {rust_type(val["type"])},')
    lines += ['}', '', '#[near]', f'impl {name} {{', '    #[init]', '    pub fn new() -> Self {', '        assert_eq!(env::predecessor_account_id(), env::current_account_id(), "FORTE initialization requires contract account");', '        assert!(!env::state_exists(), "already initialized");', '        Self {', '            owner_id: env::predecessor_account_id(),']
    for key,val in fields.items():
        initial=val['initial']; expected=val['type']
        if type(initial) is not (bool if expected=='bool' else int) or (expected=='u64' and not 0<=initial<2**64):
            raise NearUnsupported('invalid initial value')
        lines.append(f'            {key}: {str(initial).lower()},')
    lines += ['        }','    }']
    def compile_code(code, params, depth=2):
        out=[]; stack=[]; locals_seen=set()
        pad='    '*depth
        def pop():
            if not stack: raise NearUnsupported('stack underflow')
            return stack.pop()
        for ins in code:
            op=ins[0]
            if op=='PUSH_UINT':
                if type(ins[1]) is not int or not 0 <= ins[1] < 2**64: raise NearUnsupported('invalid u64 literal')
                stack.append(str(ins[1])+'u64')
            elif op=='PUSH_BOOL':
                if type(ins[1]) is not bool: raise NearUnsupported('invalid bool literal')
                stack.append(str(ins[1]).lower())
            elif op=='LOAD_STATE':
                if ins[1] not in fields: raise NearUnsupported('unknown state')
                stack.append('self.'+ident(ins[1]))
            elif op=='LOAD_ARG':
                if ins[1] not in params: raise NearUnsupported('unknown argument')
                stack.append(ident(ins[1]))
            elif op=='LOAD_LOCAL':
                if ins[1] not in locals_seen: raise NearUnsupported('unknown local')
                stack.append(ident(ins[1]))
            elif op=='STORE_LOCAL':
                v=pop(); k=ident(ins[1]); out.append(pad+f'let {k} = {v};'); locals_seen.add(k)
            elif op=='STORE_STATE':
                if ins[1] not in fields: raise NearUnsupported('unknown state')
                out.append(pad+f'self.{ident(ins[1])} = {pop()};')
            elif op=='NOT': stack.append('(!'+pop()+')')
            elif op in ('ADD','SUB','MUL','DIV','MOD','EQ','NE','GT','GE','LT','LE','AND','OR'):
                b=pop(); a=pop()
                if op in ('ADD','SUB','MUL','DIV','MOD'):
                    method={'ADD':'checked_add','SUB':'checked_sub','MUL':'checked_mul','DIV':'checked_div','MOD':'checked_rem'}[op]
                    stack.append(f'({a}).{method}({b}).expect("FORTE arithmetic fault")')
                else:
                    operator={'EQ':'==','NE':'!=','GT':'>','GE':'>=','LT':'<','LE':'<=','AND':'&&','OR':'||'}[op]
                    stack.append(f'({a} {operator} {b})')
            elif op in ('SC_AND','SC_OR'):
                a=pop(); nested, nested_stack=compile_code(ins[1],params,depth)
                if nested or len(nested_stack)!=1: raise NearUnsupported('complex short-circuit expression')
                stack.append(f'({a} {"&&" if op=="SC_AND" else "||"} {nested_stack[0]})')
            elif op=='REQUIRE': out.append(pad+f'assert!({pop()}, "FORTE require failed");')
            elif op=='IF':
                cond=pop(); yes,ys=compile_code(ins[1],params,depth+1); no,ns=compile_code(ins[2],params,depth+1)
                if ys or ns: raise NearUnsupported('branch leaves stack values')
                out += [pad+f'if {cond} {{',*yes,pad+'} else {',*no,pad+'}']
            else: raise NearUnsupported(f'unsupported NEAR opcode: {op}')
        return out,stack
    for fn, spec in funcs.items():
        ident(fn)
        if spec['visibility'] not in ('public','owner'): raise NearUnsupported('unsupported visibility')
        params=spec['params']
        if any(p in fields or p in {'self', 'owner_id'} for p in params):
            raise NearUnsupported('argument name collides with reserved or state name')
        args=', '.join(ident(k)+': '+rust_type(t) for k,t in params.items())
        sig='&mut self'+(', '+args if args else '')
        lines += ['',f'    pub fn {fn}({sig}) {{']
        if spec['visibility']=='owner':
            lines += ['        assert_eq!(env::predecessor_account_id(), self.owner_id, "FORTE owner-only");']
        body, stack=compile_code(spec['code'],params)
        if stack: raise NearUnsupported('function leaves stack values')
        lines += body+['    }']
    lines += ['', '    pub fn get_owner(&self) -> AccountId {', '        self.owner_id.clone()', '    }', '}']
    cargo='''[package]\nname = "forte-near-contract"\nversion = "0.1.0"\nedition = "2021"\n\n[lib]\ncrate-type = ["cdylib"]\n\n[dependencies]\nnear-sdk = "=5.17.2"\n'''
    readme='''# Generated NEAR contract (experimental)\n\nGenerated from FORTE. Rust source only; this tool does not compile or deploy Wasm.\nInstall Rust, wasm32-unknown-unknown target and near-cli-rs. Build with `cargo build --target wasm32-unknown-unknown --release`.\nThe generated contract must be audited and tested before any deployment.\nOwner-only FORTE functions are restricted to the NEAR account that calls `new()` at initialization. This does NOT prove identity equivalence with a FORTYX owner address. Call new() from the contract account. Initialization rejects other callers.\nSupported: u64/bool state and args, arithmetic, conditions, require, local variables. Unsupported operations fail compilation.\nNEAR storage/gas accounting differs from native FORTE. No native VM gas parity is claimed.\n'''
    build_sh='''#!/bin/sh
set -eu
command -v cargo >/dev/null 2>&1 || { echo 'Rust cargo not installed' >&2; exit 2; }
command -v rustup >/dev/null 2>&1 || { echo 'rustup not installed' >&2; exit 2; }
rustup target list --installed | grep -qx wasm32-unknown-unknown || { echo 'Run: rustup target add wasm32-unknown-unknown' >&2; exit 2; }
[ -f Cargo.lock ] || cargo generate-lockfile
cargo build --locked --target wasm32-unknown-unknown --release
'''
    lock = files('forte_lang').joinpath('near_assets', 'Cargo.lock').read_text(encoding='utf-8')
    return {'Cargo.toml':cargo,'Cargo.lock':lock,'build-near.sh':build_sh,'src/lib.rs':'\n'.join(lines)+'\n','README.md':readme,'forte-manifest.json':json.dumps({'target':'near-rust-source','source_code_hash':program['code_hash'],'status':'experimental-source-only'},indent=2)+'\n'}

def write_project(program:dict, dest:Path)->None:
    from .backends import write_sources

    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ValueError("output directory must be empty")
    write_sources(dest, generate(program))
