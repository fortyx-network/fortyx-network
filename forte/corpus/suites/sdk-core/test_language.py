import copy
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from forte_lang import (compile_contract, verify_program, execute_contract_result,
                        CompileError, ContractFault)
from forte_lang.audit import audit_program, bounded_model_check
from forte_lang.cli import cases_test, call, initial_state, metadata
from forte_lang.hashing import canonical, digest
from forte_lang.type_lab import parse_type, check_value

PROJECT = Path(__file__).resolve().parents[1]
EXAMPLES = PROJECT / 'examples'
OWNER = 'fort1'+'1'*40
OUTSIDER = 'fort1'+'2'*40

GOLDEN = {
    'forte_auto_v150.forte': 'a6ac2b9e499c55da2f8e2ef02382dea9289916a0878b3b775326c8dcfa4343a9',
    'forte_linear_v100.forte': '53c040bd2a1bc4c44815ff6747c8b5000d4871320de60feee8811bbac526342b',
    'forte_compact_proof_v160.forte': 'a434fe0164079676dacdaa4c7597f3d3e468a60701c67e61fd4b76e4b11dda94',
    'forte_borrow_v130.forte': '0e375fb96068bd4f6c60eaf15b58844eaa49e3cb3600375fab43ce8746ddcb60',
    'secure_counter_v05.forte': 'e3c964989346d0a848a772e5f7d7674d35032671a4405aed63a143ea59e3519e',
}


def compile_example(name='forte_auto_v150.forte'):
    return compile_contract((EXAMPLES/name).read_text(encoding='utf-8'))


def cli(*args):
    env = {**os.environ, 'PYTHONPATH': str(PROJECT/'src')}
    return subprocess.run([sys.executable, '-m', 'forte_lang', *map(str,args)],
                          capture_output=True, text=True, cwd=str(PROJECT), env=env, timeout=20)


class CompilerCompatibilityTests(unittest.TestCase):
    def test_golden_compiled_hash_for_all_upstream_examples(self):
        for name, expected_hash in GOLDEN.items():
            with self.subTest(name=name):
                compiled=compile_example(name)
                self.assertEqual(compiled['code_hash'], expected_hash)
                self.assertTrue(verify_program(compiled))

    def test_deterministic_compilation(self):
        self.assertEqual(canonical(compile_example()), canonical(compile_example()))

    def test_reject_tampered_program_hash(self):
        p=compile_example(); p['state']['free']['initial']=101
        with self.assertRaises(CompileError): verify_program(p)

    def test_reject_malicious_instruction_even_with_rehash(self):
        p=compile_example(); p['functions']['lock']['code']=[['EVAL', 'danger']]
        p['code_hash']=digest({k:v for k,v in p.items() if k!='code_hash'})
        with self.assertRaises(CompileError): verify_program(p)

    def test_reject_unsafe_and_unsupported_syntax(self):
        for source in [
            'contract Bad { state x: u64 = 0; pub fn exec() { exec("x"); }}',
            'contract Bad { state x: u64 = 0; pub fn f(){ while(true) {} } }',
            'contract Bad { signatures auto; signatures auto; parallel auto; pub fn f() {} }',
            'contract Bad { parallel auto; pub fn f() {} }',
        ]:
            with self.subTest(source=source):
                with self.assertRaises(CompileError): compile_contract(source)

    def test_canonical_rejects_nan(self):
        with self.assertRaises(ValueError): canonical({'x':float('nan')})

    def test_metadata(self):
        m=metadata(compile_example()); self.assertEqual(m['signature_policy'],'auto')
        self.assertIn('lock',m['functions'])

    def test_v5_is_future_intent_not_fn_signature(self):
        p=compile_example('forte_compact_proof_v160.forte')
        self.assertEqual(p['version'],5)
        self.assertEqual(p['compact_proof'],'prefer_fn_dsa_1024')


class VMTests(unittest.TestCase):
    def test_borrow_and_resource_conservation(self):
        p=compile_example('forte_borrow_v130.forte'); state=initial_state(p)
        result=call(p,state,'lock',{'amount':4})
        self.assertEqual(result['return_value'],4)
        self.assertEqual(result['state_after']['available'],96)
        self.assertEqual(result['state_after']['reserved'],4)
        self.assertEqual(state['available'],100)

    def test_failed_transfer_does_not_modify_input(self):
        p=compile_example(); state=initial_state(p); clone=copy.deepcopy(state)
        with self.assertRaises(ContractFault): call(p,state,'lock',{'amount':101})
        self.assertEqual(state,clone)

    def test_owner_only_function(self):
        p=compile_example('secure_counter_v05.forte'); state=initial_state(p)
        with self.assertRaisesRegex(ContractFault,'owner-only'):
            call(p,state,'set_paused',{'value':True},caller=OUTSIDER)
        result=call(p,state,'set_paused',{'value':True},caller=OWNER)
        self.assertTrue(result['state_after']['paused'])

    def test_gas_exhaustion_rejects(self):
        p=compile_example(); state=initial_state(p)
        with self.assertRaisesRegex(ContractFault,'gas'):
            call(p,state,'lock',{'amount':1},gas=1)
        self.assertEqual(state,initial_state(p))

    def test_view_readonly(self):
        p=compile_example();state=initial_state(p)
        self.assertEqual(call(p,state,'available',{},readonly=True)['return_value'],100)
        with self.assertRaises(ContractFault): call(p,state,'lock',{'amount':1},readonly=True)

    def test_input_type_bool_not_u64(self):
        p=compile_example()
        with self.assertRaisesRegex(ContractFault,'argument type'):
            call(p, initial_state(p),'lock',{'amount':True})

    def test_state_precondition(self):
        p=compile_example()
        with self.assertRaisesRegex(ContractFault,'schema'):
            call(p, {}, 'available', {})

    def test_nested_contract_requires_explicit_environment(self):
        source='''contract Parent {
            state counter: u64 = 0;
            pub fn trigger() { invoke "fort1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".fire(); }
        }'''
        try:
            p=compile_contract(source)
        except CompileError:
            self.skipTest('INVOKE syntax may differ across versions')
        with self.assertRaises(ContractFault): call(p,initial_state(p),'trigger',{})

    def test_fixture_sequence(self):
        result=cases_test(compile_example(), EXAMPLES/'quantum_vault.cases.json')
        self.assertTrue(result['ok'],result['failed'])
        self.assertEqual(result['passed'],6)
        self.assertEqual(result['final_state'],{'free':90,'locked':10})

    def test_fixture_with_wrong_expectation_fails(self):
        with tempfile.TemporaryDirectory() as t:
            fixture=Path(t)/'bad.json'
            fixture.write_text(json.dumps({'cases':[{'function':'available','return':999}]}))
            result=cases_test(compile_example(),fixture)
            self.assertFalse(result['ok'])

    def test_audit_and_bounded_exploration(self):
        p=compile_example('secure_counter_v05.forte')
        self.assertTrue(audit_program(p)['verified_bytecode'])
        r=bounded_model_check(p,depth=1,max_probes=100)
        self.assertIn('probes',r)

    def test_offchain_generic_type_checker_does_not_copy_resource(self):
        self.assertEqual(str(parse_type('Option<u64>')),'Option<u64>')
        self.assertTrue(check_value({'Some':7},'Option<u64>'))
        self.assertFalse(check_value({'Some':True},'Option<u64>'))
        self.assertFalse(check_value(3,'resource'))


class CLITests(unittest.TestCase):
    def test_version(self):
        result=cli('--version'); self.assertEqual(result.returncode,0)
        version = (PROJECT / 'VERSION').read_text().strip()
        package = tomllib.loads((PROJECT / 'pyproject.toml').read_text())
        self.assertEqual(package['project']['version'], version)
        self.assertEqual(result.stdout.strip(), 'fortec ' + version)

    def test_check(self):
        result=cli('check',EXAMPLES/'forte_auto_v150.forte')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(json.loads(result.stdout)['ok'])

    def test_build_and_verify_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'built.json'
            result=cli('build',EXAMPLES/'forte_auto_v150.forte','--target','fortyx','--out',out)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(out.exists())
            verify=cli('verify',out)
            self.assertEqual(verify.returncode,0,verify.stderr)
            self.assertEqual(json.loads(out.read_text()),compile_example())

    def test_near_and_bitcoin_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "near.json"
            project = root / "near"
            result = cli("build", EXAMPLES / "secure_counter_v05.forte", "--target", "near",
                         "--out", out, "--source-dir", project)
            self.assertEqual(result.returncode, 0, result.stderr)
            artifact = json.loads(out.read_text())
            self.assertFalse(artifact["wasm_compiled"])
            self.assertEqual((project / "src/lib.rs").read_text(), artifact["files"]["src/lib.rs"])
            result = cli("bitcoin-policy", EXAMPLES / "bitcoin_taproot_policy.json",
                         "--out", root / "policy.json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads((root / "policy.json").read_text())["target"],
                             "bitcoin-tapscript-leaf")

    def test_unsupported_backend_fails_closed(self):
        for target in ('ethereum','hyperevm','arc','solana','wasm'):
            with self.subTest(target=target):
                result=cli('build',EXAMPLES/'forte_auto_v150.forte','--target',target)
                self.assertNotEqual(result.returncode,0)
                self.assertIn('unsupported',result.stderr)

    def test_invalid_artifact_fails(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'malicious.json'; p.write_text(json.dumps({'version':4}))
            self.assertNotEqual(cli('verify',p).returncode,0)

    def test_run_returns_state_and_gas(self):
        result=cli('run',EXAMPLES/'forte_auto_v150.forte','--function','lock','--args','{"amount":7}')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)['state_after']['free'],93)

    def test_cli_cases(self):
        result=cli('test',EXAMPLES/'forte_auto_v150.forte','--cases',EXAMPLES/'quantum_vault.cases.json')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)['passed'],6)

    def test_no_behavioral_tests_is_disclosed(self):
        result=cli('test',EXAMPLES/'forte_auto_v150.forte')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('No behavioral tests executed',result.stdout)

    def test_audit_command(self):
        result=cli('audit',EXAMPLES/'forte_auto_v150.forte','--depth','1')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('bounded_model_check',result.stdout)

    def test_source_not_overwritten(self):
        p=EXAMPLES/'forte_auto_v150.forte'
        result=cli('build',p,'--out',p)
        self.assertNotEqual(result.returncode,0)


if __name__=='__main__': unittest.main()
