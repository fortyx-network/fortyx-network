"""NEAR-adjacent WASM arithmetic execution subset, not NEAR protocol support.

Runs import-free WASM as an unprivileged research subprocess using Node/V8.
Missing: NEAR host APIs, Promise scheduling, gas metering, storage, balances,
account model, state commitment, consensus. Never run untrusted public WASM.
"""
from __future__ import annotations
import base64
import json
from pathlib import Path
import re
import shutil
import subprocess

RUNNER=Path(__file__).resolve().parent.parent/'tools'/'near_wasm_lab_runner.cjs'
class NearWasmFault(ValueError):pass


def run_wasm(wasm:bytes, function:str, args:list[int], *, timeout:float=2.0)->int:
    if type(wasm) is not bytes or not 8<=len(wasm)<=65536 or wasm[:8]!=b'\x00asm\x01\x00\x00\x00':
        raise NearWasmFault('invalid or oversized WASM module')
    if type(function) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]{0,63}',function) is None:
        raise NearWasmFault('invalid WASM export')
    if type(args) is not list or len(args)>8 or any(type(x) is not int or not -(1<<31)<=x<(1<<31) for x in args):
        raise NearWasmFault('only bounded i32 arguments supported')
    if type(timeout) not in (int,float) or not 0.1<=timeout<=3:
        raise NearWasmFault('invalid execution timeout')
    node=shutil.which('node')
    if not node: raise NearWasmFault('Node/V8 WASM runtime not installed')
    request=json.dumps({'wasm':base64.b64encode(wasm).decode(),'func':function,'args':args})
    try:
        proc=subprocess.run([node,'--max-old-space-size=64',str(RUNNER)],input=request,
                            text=True,capture_output=True,timeout=timeout,check=False)
        if proc.returncode or len(proc.stdout)>2048:
            raise NearWasmFault('WASM worker failed or exceeded output limit')
        outcome=json.loads(proc.stdout)
    except (subprocess.TimeoutExpired,ValueError,json.JSONDecodeError) as exc:
        raise NearWasmFault('WASM worker timed out or returned invalid output') from exc
    if not outcome.get('ok'):
        raise NearWasmFault('WASM rejected: '+str(outcome.get('error','unknown')))
    if type(outcome.get('result')) is not int:
        raise NearWasmFault('invalid WASM result')
    return outcome['result']
