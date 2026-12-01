import argparse
import json
from pathlib import Path
from .forte_contract import compile_contract
from .forte_audit import audit_program, bounded_model_check

def main():
    ap=argparse.ArgumentParser(description='FORTE static audit and bounded model check (not a formal proof)')
    ap.add_argument('source')
    ap.add_argument('--depth',type=int,default=2)
    ap.add_argument('--max-probes',type=int,default=2000)
    args=ap.parse_args()
    src=Path(args.source).read_text(encoding='utf-8')
    program=compile_contract(src)
    print(json.dumps({'audit':audit_program(program),
                      'bounded_model_check':bounded_model_check(program,depth=args.depth,max_probes=args.max_probes)},
                     indent=2,ensure_ascii=False))

if __name__=='__main__': main()
