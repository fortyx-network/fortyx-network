"""Multilingual offline diagnostics for the v0.3.1 canonical IR."""
from .contract import compile_contract, verify_program
from .ir import make_ir, verify_ir
from .hashing import digest
from .cli import metadata
MESSAGES = {
 'ja': ('コンパイル成功','コンパイルに失敗しました','チェーン上での動作は未検証です'),
 'en': ('Compilation succeeded','Compilation failed','On-chain execution has not been verified'),
 'zh': ('编译成功','编译失败','尚未验证链上执行'),
 'ko': ('컴파일 성공','컴파일 실패','온체인 실행은 검증되지 않았습니다'),
 'es': ('Compilación correcta','Error de compilación','No se ha verificado la ejecución en cadena'),
 'fr': ('Compilation réussie','Échec de compilation','Exécution sur chaîne non vérifiée'),
 'de': ('Kompilierung erfolgreich','Kompilierung fehlgeschlagen','On-Chain-Ausführung nicht verifiziert'),
 'pt': ('Compilação concluída','Falha na compilação','Execução na cadeia não verificada'),
}
def diagnose(source: str, locale='en'):
    if locale not in MESSAGES: raise ValueError('unsupported locale')
    if len(source.encode('utf-8')) > 1048576: raise ValueError('source too large')
    ok, fail, caution = MESSAGES[locale]
    try:
        program=compile_contract(source)
        verify_program(program)
        ir=make_ir(program)
        verify_ir(ir)
        return {'ok':True,'message':ok,'warning':caution,'ir_hash':digest(ir),
                'abi':metadata(program),'cfg':analyze_program(program),
                'typecheck':{'valid':True,'scope':'canonical FORTE bytecode verifier'},
                'mode':'offline static analysis only'}
    except (ValueError, TypeError, KeyError, RuntimeError) as exc:
        return {'ok':False,'message':fail,'error':str(exc)[:500],
                'mode':'offline static analysis only'}
def analyze_program(program):
    result={}
    for name, fn in program['functions'].items():
        code=fn.get('code', [])
        leaders={0}
        for i,ins in enumerate(code):
            if not isinstance(ins,dict): continue
            for key in ('target','else_target'):
                dest=ins.get(key)
                if type(dest) is int and 0<=dest<len(code): leaders.add(dest)
            if str(ins.get('op','')).upper() in ('JUMP','JUMP_IF_FALSE','RETURN') and i+1<len(code):leaders.add(i+1)
        starts=sorted(leaders)
        result[name]={'blocks':[{'start':start,'end':starts[j+1] if j+1<len(starts) else len(code)} for j,start in enumerate(starts)],'instruction_count':len(code)}
    return {'contract':program['name'],'functions':result,'optimization':'analysis only'}
