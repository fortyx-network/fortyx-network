"""Machine-check SMALL protocol kernels with Z3 SMT solver (not full formal verification).

A proof passes only if Z3 actually returns `unsat` for the negation of the
stated safety property. No Z3 available => NOT VERIFIED, never a green result.
"""
from __future__ import annotations
import argparse
import ctypes as C
from ctypes.util import find_library
import json
from pathlib import Path
import shutil
import subprocess

ROOT=Path(__file__).resolve().parent.parent/'proofs'
NAMES=('resource_conservation','nonce_no_replay','linear_ticket_no_double_consume')


def _with_native_z3(text: str) -> str | None:
    path=find_library('z3')
    if not path:
        return None
    lib=C.CDLL(path)
    lib.Z3_mk_config.argtypes=[];lib.Z3_mk_config.restype=C.c_void_p
    lib.Z3_mk_context.argtypes=[C.c_void_p];lib.Z3_mk_context.restype=C.c_void_p
    lib.Z3_del_config.argtypes=[C.c_void_p];lib.Z3_del_config.restype=None
    lib.Z3_del_context.argtypes=[C.c_void_p];lib.Z3_del_context.restype=None
    lib.Z3_eval_smtlib2_string.argtypes=[C.c_void_p,C.c_char_p];lib.Z3_eval_smtlib2_string.restype=C.c_char_p
    config=lib.Z3_mk_config()
    if not config:
        raise RuntimeError('Z3 config allocation failed')
    ctx=lib.Z3_mk_context(config)
    if not ctx:
        lib.Z3_del_config(config)
        raise RuntimeError('Z3 context allocation failed')
    try:
        output=lib.Z3_eval_smtlib2_string(ctx,text.encode('utf-8'))
        return output.decode('utf-8') if output is not None else ''
    finally:
        lib.Z3_del_context(ctx);lib.Z3_del_config(config)


def _check(script: Path) -> dict:
    data=script.read_text(encoding='utf-8')
    if script.stat().st_size>65536 or '(check-sat)' not in data:
        raise ValueError('invalid proof input')
    binary=shutil.which('z3')
    if binary:
        res=subprocess.run([binary,'-in'],input=data,text=True,capture_output=True,
                           check=False,timeout=20)
        raw=res.stdout.strip() if res.returncode==0 else 'error: '+res.stderr[:256]
    else:
        raw=_with_native_z3(data)
    if raw is None:
        return {'proof':script.stem,'status':'NOT VERIFIED','solver':'unavailable'}
    replies=raw.strip().splitlines()
    # Any parse/unknown/timeout result is a failure, never a successful proof.
    verified=replies==['unsat']
    return {'proof':script.stem,'status':'PROVED (restricted model)' if verified else 'NOT PROVED',
            'solver':'Z3','response':raw[:1024]}


def run() -> dict:
    results=[_check(ROOT/(name+'.smt2')) for name in NAMES]
    return {'scope':'isolated arithmetic/linearity proof kernels only; not chain correctness',
            'all_restricted_models_proved':all(x['status'].startswith('PROVED') for x in results),
            'proofs':results}


def main(argv=None):
    p=argparse.ArgumentParser(description='Run small FORTE safety obligations through Z3')
    p.add_argument('--output',type=Path)
    a=p.parse_args(argv)
    result=run();json_output=json.dumps(result,indent=2)
    if a.output:a.output.write_text(json_output+'\n')
    print(json_output)
    return 0 if result['all_restricted_models_proved'] else 2

if __name__=='__main__':raise SystemExit(main())
