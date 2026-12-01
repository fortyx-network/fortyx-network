"""Offline fail-closed security review gate for FORTE source files.

A review gate is not a proof of security or a replacement for a borrow checker.
"""
from __future__ import annotations

import argparse
import json
import hashlib
from pathlib import Path
from .ownership import safety_report, ordered_effect_report
from .resource_sequence import resource_sequence_report

MAX_SOURCE_BYTES = 1024 * 1024


def review_source(source: str, *, reject_external_before_write: bool = True,
                  reject_resource_after_external: bool = False):
    if not isinstance(source, str):
        raise TypeError('source must be text')
    if len(source.encode('utf-8')) > MAX_SOURCE_BYTES:
        raise ValueError('source exceeds 1 MiB')
    compiler = safety_report(source)
    if not compiler['ok']:
        return {'ok': False, 'compile_ok': False, 'findings': [
            {'rule': d['code'], 'severity': 'error', 'message': d['message']}
            for d in compiler['diagnostics']], 'limitations': compiler['limitations']}
    effects = ordered_effect_report(source)
    if not effects['ok']:
        return {'ok': False, 'compile_ok': True, 'findings': [
            {'rule': 'ANALYSIS_FAILED', 'severity': 'error', 'message': str(effects['diagnostics'])}],
            'limitations': ['Effect analysis did not complete; fail closed']}
    findings = []
    for function, flags in sorted(effects['functions'].items()):
        if flags['external_call_before_state_write']:
            findings.append({'function': function, 'rule': 'EXTERNAL_BEFORE_WRITE',
                             'severity': 'error' if reject_external_before_write else 'warning',
                             'message': 'External call can precede state mutation on an approximate path'})
        if flags['state_write_before_external_call']:
            findings.append({'function': function, 'rule': 'WRITE_BEFORE_EXTERNAL',
                             'severity': 'warning',
                             'message': 'State mutation can precede external call; review authorization and reentrancy'})
    resources = resource_sequence_report(source)
    if not resources.get('ok'):
        findings.append({'rule': 'RESOURCE_ANALYSIS_FAILED', 'severity': 'error',
                         'message': 'Resource flow analysis failed; review cannot pass'})
    else:
        for function, flags in sorted(resources['functions'].items()):
            if flags['truncated']:
                findings.append({'function': function, 'rule': 'RESOURCE_ANALYSIS_TRUNCATED',
                                 'severity': 'error', 'message': 'Resource analysis coverage was truncated'})
            if flags['external_call_before_resource']:
                findings.append({'function': function, 'rule': 'EXTERNAL_BEFORE_RESOURCE',
                                 'severity': 'error' if reject_resource_after_external else 'warning',
                                 'message': 'External invocation can precede resource mutation on an approximate path'})
            if flags['resource_before_external_call']:
                findings.append({'function': function, 'rule': 'RESOURCE_BEFORE_EXTERNAL',
                                 'severity': 'warning',
                                 'message': 'Resource mutation can precede external invocation on an approximate path'})
    return {'ok': not any(f['severity'] == 'error' for f in findings),
            'compile_ok': True, 'contract': effects['contract'], 'findings': findings,
            'limitations': effects['limitations'] + resources.get('limitations', []) + [
                'Passing does not prove lifetime safety, authorization or exploit freedom',
                'Only checks implemented compiler and opcode-level effect rules']}


def discover_sources(roots, *, max_files=2048):
    """Deterministically discover .forte files without traversing symlink directories.

    Explicit files are supported; directories are walked without following links.
    Missing roots fail closed instead of silently producing an empty scan.
    """
    import os
    found = set()
    for root in roots:
        path = Path(root)
        if path.is_symlink():
            raise ValueError(f'symlink scan root is not allowed: {path}')
        if path.is_file():
            if path.suffix != '.forte':
                raise ValueError(f'expected .forte source: {path}')
            found.add(str(path.resolve()))
        elif path.is_dir():
            for base, dirs, files in os.walk(path, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink() and d not in ('.git', 'node_modules', '.venv'))
                for name in sorted(files):
                    item = Path(base) / name
                    if name.endswith('.forte') and not item.is_symlink():
                        found.add(str(item.resolve()))
                        if len(found) > max_files:
                            raise ValueError(f'more than {max_files} FORTE files')
        else:
            raise ValueError(f'cannot scan missing or unsupported root: {path}')
        if len(found) > max_files:
            raise ValueError(f'more than {max_files} FORTE files')
    if not found:
        raise ValueError('no .forte source files found')
    return sorted(found)


def finding_fingerprint(filename, finding):
    """Stable finding identity independent of machine-specific absolute paths."""
    key = '\x00'.join((str(filename).replace('\\', '/'),
                         str(finding.get('rule', 'UNKNOWN')),
                         str(finding.get('function', '')),
                         str(finding.get('message', ''))))
    return hashlib.sha256(key.encode('utf-8')).hexdigest()


def compare_baseline(report, baseline):
    """Compare rule/function/message findings with a prior JSON gate report.

    The baseline is only a triage aid: it cannot turn an unsafe scan into pass.
    """
    if not isinstance(baseline, dict) or not isinstance(baseline.get('files'), dict):
        raise ValueError('baseline must be a FORTE JSON gate report')
    def signatures(data):
        return {finding_fingerprint(filename, f)
                for filename, r in data['files'].items()
                for f in r.get('findings', [])}
    current = signatures(report)
    old = signatures(baseline)
    return {'new': sorted(current - old), 'resolved': sorted(old - current),
            'unchanged': len(current & old), 'gate_passed': report['ok'],
            'note': 'Baseline does not waive current security failures'}


def review_files(paths, *, reject_external_before_write=True,
                 reject_resource_after_external=False):
    results = {}
    for filename in paths:
        path = Path(filename)
        try:
            if path.stat().st_size > MAX_SOURCE_BYTES:
                raise ValueError('file exceeds 1 MiB')
            source = path.read_text(encoding='utf-8')
            result = review_source(source, reject_external_before_write=reject_external_before_write,
                                   reject_resource_after_external=reject_resource_after_external)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            result = {'ok': False, 'compile_ok': False, 'findings': [
                {'rule': 'INPUT_ERROR', 'severity': 'error', 'message': str(exc)}],
                'limitations': ['Input could not be inspected']}
        results[str(path)] = result
    return {'ok': bool(results) and all(r['ok'] for r in results.values()),
            'files': results, 'mode': 'offline conservative review; not a security certification'}


def to_sarif(report):
    """Export review results as SARIF 2.1.0 for CI code-scanning tools.

    Source locations are deliberately file-only: the current compiler does not
    expose trustworthy source spans for all findings.
    """
    if not isinstance(report, dict) or not isinstance(report.get('files'), dict):
        raise ValueError('expected a review_files report')
    rules = {}
    results = []
    for filename, review in sorted(report['files'].items()):
        for finding in review.get('findings', []):
            rule = str(finding.get('rule', 'UNKNOWN'))
            severity = finding.get('severity', 'warning')
            level = {'error': 'error', 'warning': 'warning', 'info': 'note'}.get(severity, 'warning')
            rules[rule] = {'id': rule, 'shortDescription': {'text': rule}}
            results.append({
                'ruleId': rule,
                'level': level,
                'message': {'text': str(finding.get('message', 'Unspecified finding'))},
                'locations': [{'physicalLocation': {'artifactLocation': {
                    'uri': Path(filename).resolve().as_uri()}}}],
                'properties': {'function': finding.get('function', ''),
                               'locationPrecision': 'file-only'}
            })
    if not report['ok'] and not results:
        rule = 'FORTE-NO-INPUT'
        rules[rule] = {'id': rule, 'shortDescription': {'text': 'No source files reviewed'}}
        results.append({'ruleId': rule, 'level': 'error',
                        'message': {'text': 'No source files reviewed'}})
    return {'version': '2.1.0', '$schema':
            'https://json.schemastore.org/sarif-2.1.0.json',
            'runs': [{'tool': {'driver': {'name': 'FORTE Security Gate',
                                         'version': '0.7.1',
                                         'rules': [rules[k] for k in sorted(rules)]}},
                      'results': results,
                      'properties': {'gatePassed': report['ok'],
                                     'limitations': 'Static review is not a security proof'}}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Offline FORTE compile and effect review gate')
    parser.add_argument('files', nargs='+', help='FORTE source files or directories')
    parser.add_argument('--baseline', help='Prior JSON report for new/resolved finding comparison')
    parser.add_argument('--allow-external-before-write', action='store_true',
                        help='Report external-before-write as warning, not error')
    parser.add_argument('--reject-external-before-resource', action='store_true',
                        help='Fail on an external invocation preceding a resource mutation')
    parser.add_argument('--format', choices=('json', 'sarif'), default='json',
                        help='Machine-readable output format')
    parser.add_argument('--output', help='Write report to file instead of stdout')
    args = parser.parse_args(argv)
    try:
        files = discover_sources(args.files)
        report = review_files(files, reject_external_before_write=not args.allow_external_before_write,
                              reject_resource_after_external=args.reject_external_before_resource)
        if args.baseline:
            baseline = json.loads(Path(args.baseline).read_text(encoding='utf-8'))
            report['baseline_comparison'] = compare_baseline(report, baseline)
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        report = {'ok': False, 'files': {'<scan>': {'ok': False, 'findings': [
            {'rule': 'SCAN_ERROR', 'severity': 'error', 'message': str(exc)}]}},
            'mode': 'fail-closed scan'}
    payload = to_sarif(report) if args.format == 'sarif' else report
    encoded = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True)
    if args.output:
        Path(args.output).write_text(encoded + '\n', encoding='utf-8')
    else:
        print(encoded)
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
