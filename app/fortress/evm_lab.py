"""Bounded, OFF-CONSENSUS EVM opcode lab, NOT Ethereum-compatible execution.

Opt-in, localhost-only research tool for ABI/RPC integration tests. Intentionally
fails closed on CALL/CREATE/precompiles/unknown opcodes and unsupported gas rules.
Do not use as a consensus VM, wallet backend, or to accept real assets.
"""
from __future__ import annotations
from dataclasses import dataclass
from .evm_primitives import keccak256, validate_address

WORD=(1<<256)-1
MAX_CODE=8192
MAX_MEMORY=65536
MAX_STEPS=25000

def _as_signed(word: int) -> int:
    """Interpret a 256-bit EVM word as signed two's-complement."""
    return word if word < (1 << 255) else word - (1 << 256)

def _signed_word(value: int) -> int:
    return value & WORD

class EVMFault(ValueError): pass

@dataclass
class EVMResult:
    returned: bytes
    storage: dict[int,int]
    steps: int
    logs: list
    reverted: bool=False

def _jumpdests(code: bytes):
    dests=set(); pc=0
    while pc<len(code):
        op=code[pc]
        if op==0x5b: dests.add(pc)
        pc+=1+(op-0x5f if 0x60<=op<=0x7f else 0)
    return dests

def execute(code:bytes, calldata:bytes=b'', *, storage:dict|None=None, address='0x'+'00'*20,
            caller='0x'+'00'*20, value=0, number=0, chain_id=913701, gas_steps=MAX_STEPS):
    if type(code) is not bytes or len(code)>MAX_CODE or type(calldata) is not bytes or len(calldata)>65536:
        raise EVMFault('code or calldata too large')
    if not validate_address(address) or not validate_address(caller) or type(value) is not int or value<0 or value>WORD:
        raise EVMFault('invalid caller, address or value')
    if type(chain_id) is not int or not 0<chain_id<2**64 or type(number) is not int or number<0:
        raise EVMFault('invalid block context')
    if type(gas_steps) is not int or not 1<=gas_steps<=MAX_STEPS:
        raise EVMFault('invalid step budget')
    mem=bytearray(MAX_MEMORY)
    stack=[]; pc=0; steps=0; logs=[]
    st=dict(storage or {})
    if len(st)>4096 or any(type(k) is not int or type(v) is not int or not 0<=k<=WORD or not 0<=v<=WORD for k,v in st.items()):
        raise EVMFault('invalid storage snapshot')
    dests=_jumpdests(code)
    def push(v):
        if len(stack)>=1024: raise EVMFault('EVM stack overflow')
        stack.append(v&WORD)
    def pop():
        if not stack: raise EVMFault('EVM stack underflow')
        return stack.pop()
    def view(offset, size):
        if offset>MAX_MEMORY or size>MAX_MEMORY or offset+size>MAX_MEMORY: raise EVMFault('EVM memory limit exceeded')
        return offset, size
    while pc<len(code):
        steps+=1
        if steps>gas_steps: raise EVMFault('EVM laboratory instruction budget exceeded (not Ethereum gas)')
        op=code[pc]; pc+=1
        if op==0x00: break
        if op==0x5f: push(0); continue
        if 0x60<=op<=0x7f:
            n=op-0x5f
            push(int.from_bytes((code[pc:pc+n]+bytes(max(0,pc+n-len(code)))),'big'))
            pc+=n; continue
        if 0x80<=op<=0x8f:
            n=op-0x7f
            if len(stack)<n: raise EVMFault('EVM stack underflow')
            push(stack[-n]); continue
        if 0x90<=op<=0x9f:
            n=op-0x8f
            if len(stack)<n+1: raise EVMFault('EVM stack underflow')
            stack[-1],stack[-1-n]=stack[-1-n],stack[-1]; continue
        if op==0x01: a=pop();b=pop();push(a+b)
        elif op==0x02: a=pop();b=pop();push(a*b)
        elif op==0x03: a=pop();b=pop();push(a-b)
        elif op==0x04: a=pop();b=pop();push(a//b if b else 0)
        elif op==0x05:
            a=_as_signed(pop());b=_as_signed(pop())
            if b==0: push(0)
            else: push(_signed_word((abs(a)//abs(b)) * (-1 if (a<0) != (b<0) else 1)))
        elif op==0x06: a=pop();b=pop();push(a%b if b else 0)
        elif op==0x07:
            a=_as_signed(pop());b=_as_signed(pop())
            push(_signed_word((abs(a)%abs(b)) * (-1 if a<0 else 1)) if b else 0)
        elif op==0x08:
            a=pop();b=pop();modulus=pop()
            push((a+b)%modulus if modulus else 0)
        elif op==0x09:
            a=pop();b=pop();modulus=pop()
            push((a*b)%modulus if modulus else 0)
        elif op==0x0a:
            base=pop();exponent=pop();push(pow(base,exponent,1<<256))
        elif op==0x0b:
            byte_index=pop();value=pop()
            if byte_index>=32:push(value)
            else:
                bits=(byte_index+1)*8;mask=(1<<bits)-1
                push((value| (WORD^mask)) if (value & (1<<(bits-1))) else (value&mask))
        elif op==0x10: a=pop();b=pop();push(int(a<b))
        elif op==0x11: a=pop();b=pop();push(int(a>b))
        elif op==0x12: a=_as_signed(pop());b=_as_signed(pop());push(int(a<b))
        elif op==0x13: a=_as_signed(pop());b=_as_signed(pop());push(int(a>b))
        elif op==0x14: a=pop();b=pop();push(int(a==b))
        elif op==0x15: push(int(pop()==0))
        elif op==0x16: a=pop();b=pop();push(a&b)
        elif op==0x17: a=pop();b=pop();push(a|b)
        elif op==0x18: a=pop();b=pop();push(a^b)
        elif op==0x19: push(WORD^pop())
        elif op==0x1a:
            index=pop();word=pop();push((word >> (8*(31-index))) & 255 if index<32 else 0)
        elif op==0x1b: shift=pop();val=pop();push((val<<shift) if shift<256 else 0)
        elif op==0x1c: shift=pop();val=pop();push((val>>shift) if shift<256 else 0)
        elif op==0x1d:
            shift=pop();val=_as_signed(pop())
            push(_signed_word(val >> shift) if shift<256 else (WORD if val<0 else 0))
        elif op==0x20:
            offset=pop();size=pop();offset,size=view(offset,size)
            push(int.from_bytes(keccak256(bytes(mem[offset:offset+size])),'big'))
        elif op==0x30: push(int(address[2:],16))
        elif op==0x33: push(int(caller[2:],16))
        elif op==0x34: push(value)
        elif op==0x35:
            offset=pop();push(int.from_bytes((calldata[offset:offset+32].ljust(32,b'\0')),'big'))
        elif op==0x36: push(len(calldata))
        elif op==0x37:
            offset=pop();data_offset=pop();size=pop();offset,size=view(offset,size)
            mem[offset:offset+size]=(calldata[data_offset:data_offset+size].ljust(size,b'\0'))
        elif op==0x38: push(len(code))
        elif op==0x3d: push(0)  # no subcall support: last returndata is initially empty
        elif op==0x39:
            offset=pop();data_offset=pop();size=pop();offset,size=view(offset,size)
            mem[offset:offset+size]=(code[data_offset:data_offset+size].ljust(size,b'\0'))
        elif op==0x43: push(number)
        elif op==0x46: push(chain_id)
        elif op==0x50: pop()
        elif op==0x51: offset=pop();offset,_=view(offset,32);push(int.from_bytes(mem[offset:offset+32],'big'))
        elif op==0x52: offset=pop();val=pop();offset,_=view(offset,32);mem[offset:offset+32]=val.to_bytes(32,'big')
        elif op==0x53: offset=pop();val=pop();offset,_=view(offset,1);mem[offset]=val&255
        elif op==0x54: push(st.get(pop(),0))
        elif op==0x55:
            key=pop();val=pop();st[key]=val
            if len(st)>4096: raise EVMFault('EVM storage size limit')
        elif op==0x56:
            dest=pop()
            if dest not in dests: raise EVMFault('invalid EVM jump')
            pc=dest
        elif op==0x57:
            dest=pop();cond=pop()
            if cond:
                if dest not in dests: raise EVMFault('invalid EVM conditional jump')
                pc=dest
        elif op==0x58: push(pc-1)
        elif op==0x5b: pass
        elif op==0x5e:
            dest=pop();src=pop();size=pop()
            dest,size=view(dest,size);src,_=view(src,size)
            mem[dest:dest+size]=bytes(mem[src:src+size])
        elif 0xa0<=op<=0xa4:
            offset=pop();size=pop();offset,size=view(offset,size)
            topics=[pop() for _ in range(op-0xa0)]
            if len(logs)>=64:raise EVMFault('too many EVM logs')
            logs.append({'topics':topics,'data':'0x'+bytes(mem[offset:offset+size]).hex()})
        elif op==0xf3 or op==0xfd:
            offset=pop();size=pop();offset,size=view(offset,size)
            result=bytes(mem[offset:offset+size])
            return EVMResult(result, dict(storage or {}) if op==0xfd else st,steps,[] if op==0xfd else logs,op==0xfd)
        else:
            # CALL, DELEGATECALL, CREATE, SELFDESTRUCT, precompiles, etc are deliberately unsupported.
            raise EVMFault(f'unsupported EVM laboratory opcode 0x{op:02x}')
    return EVMResult(b'', st,steps,logs)
