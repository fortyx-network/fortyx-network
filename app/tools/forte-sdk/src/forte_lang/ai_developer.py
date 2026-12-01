"""Offline deterministic assistant; no AI model or external network calls."""
from .developer import diagnose
from .contract import NAME_RE, RESERVED

def generate_counter(name='Counter'):
    if not isinstance(name,str) or not NAME_RE.fullmatch(name) or name in RESERVED:
        raise ValueError('invalid contract name')
    return f"""contract {name} {{\n  state count: u64 = 0;\n  pub fn increment(by: u64) {{\n    require (by > 0 && by <= 100);\n    set count = count + by;\n  }}\n}}\n"""

def review(source):
    return diagnose(source)

def suggest_fixes(source):
    result = diagnose(source)
    if result['ok']:
        return {'ok': True, 'suggestions': [], 'generated_by': 'offline rules'}
    error = result.get('error', '')
    suggestions = []
    if 'expected' in error:
        suggestions.append('Check missing braces, semicolons, and required tokens near the reported parser error.')
    if 'borrow' in error.lower():
        suggestions.append('End the active borrow scope before writing or invoking another contract.')
    if 'type' in error.lower():
        suggestions.append('Compare parameter, state, and expression types; implicit conversions are not supported.')
    if not suggestions:
        suggestions.append('Inspect the compiler error and compare the source against a working FORTE example.')
    return {'ok': False, 'compiler_error': error, 'suggestions': suggestions, 'generated_by': 'offline rules'}

def generate_tests(source):
    result = diagnose(source)
    if not result['ok']:
        return {'ok': False, 'error': result.get('error')}
    return {'ok': True, 'test_plan': ['Compile and verify program', 'Check unauthorized caller rejection for owner-only functions', 'Check invalid argument types', 'Check gas limit rollback', 'Check state invariants after successful execution'], 'generated_by': 'offline rules'}


def validate_candidate(source, candidate, *, max_chars=100_000):
    """Fail-closed compiler gate for an externally suggested source replacement.

    No remote AI is called. Never executes or deploys candidate code.
    A successful compile is NOT a security approval.
    """
    if not isinstance(source, str) or not isinstance(candidate, str):
        raise TypeError('source and candidate must be strings')
    if len(source) > max_chars or len(candidate) > max_chars:
        raise ValueError('source too large')
    before = diagnose(source)
    after = diagnose(candidate)
    # Compare compiler-derived effects, not AI-generated claims. These are review
    # warnings, never evidence that a change is safe or equivalent.
    from .ownership import effect_report, ordered_effect_report
    findings = []
    before_effects = effect_report(source) if before['ok'] else None
    after_effects = effect_report(candidate) if after['ok'] else None
    if after_effects and after_effects['ok']:
        old = before_effects['functions'] if before_effects and before_effects['ok'] else {}
        for function, details in after_effects['functions'].items():
            previous = old.get(function, {})
            for field, rule in (('writes', 'NEW_STATE_WRITE'),
                                ('external_calls', 'NEW_EXTERNAL_CALL')):
                additions = sorted(set(details[field]) - set(previous.get(field, [])))
                if additions:
                    findings.append({'function': function, 'rule': rule, 'targets': additions})
            if details['visibility'] == 'public' and previous.get('visibility') != 'public':
                findings.append({'function': function, 'rule': 'NEW_PUBLIC_ENTRYPOINT'})
        ordering = ordered_effect_report(candidate)
        if ordering['ok']:
            for function, flags in ordering['functions'].items():
                if flags['external_call_before_state_write']:
                    findings.append({'function': function, 'rule': 'CALL_BEFORE_STATE_WRITE'})
    return {'review_findings': findings, 'manual_review_required': True,
            'accepted_for_review': bool(after['ok']), 'original_compiles': bool(before['ok']),
            'candidate_compiles': bool(after['ok']),
            'candidate_error': None if after['ok'] else after.get('error', after.get('message')),
            'changed': source != candidate, 'executed': False, 'deployed': False,
            'warning': 'Compilation is not proof of correctness, security, or semantic equivalence'}


def propose_with_openai(source, instruction, *, api_key, model='gpt-4.1-mini',
                        endpoint='https://api.openai.com/v1/chat/completions', timeout=20,
                        transport=None):
    """Explicit opt-in remote suggestion, always gated by local FORTE compilation.

    Source code is sent to the configured endpoint. No candidate is applied,
    executed, or deployed. A caller must review even compiling suggestions.
    """
    import json
    from urllib.parse import urlsplit
    from urllib.request import Request, urlopen
    if not isinstance(source, str) or not isinstance(instruction, str):
        raise TypeError('source and instruction must be strings')
    if not source or len(source) > 100_000 or not instruction.strip() or len(instruction) > 4000:
        raise ValueError('invalid source or instruction length')
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError('explicit API key required')
    if not isinstance(model, str) or not model or len(model) > 128:
        raise ValueError('invalid model')
    parsed = urlsplit(endpoint)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError('HTTPS endpoint required')
    if type(timeout) not in (int, float) or not 0 < timeout <= 60:
        raise ValueError('invalid timeout')
    payload = json.dumps({'model': model, 'temperature': 0,
                          'messages': [
                              {'role': 'system', 'content': 'Return only a complete FORTE smart contract. No markdown fences. Never request secrets.'},
                              {'role': 'user', 'content': 'Instruction: '+instruction+'\n\nFORTE source:\n'+source}]},
                         ensure_ascii=False).encode('utf-8')
    request = Request(endpoint, data=payload, headers={
        'Authorization': 'Bearer '+api_key, 'Content-Type': 'application/json'}, method='POST')
    opener = transport if transport is not None else urlopen
    with opener(request, timeout=timeout) as response:
        raw = response.read(512_001)
    if len(raw) > 512_000:
        raise ValueError('AI response too large')
    answer = json.loads(raw.decode('utf-8'))
    candidate = answer['choices'][0]['message']['content']
    if not isinstance(candidate, str):
        raise ValueError('invalid AI response')
    candidate = candidate.strip()
    if candidate.startswith('```'):
        lines = candidate.splitlines()
        if len(lines) >= 3 and lines[-1].strip() == '```':
            candidate = '\n'.join(lines[1:-1]).strip()
    gate = validate_candidate(source, candidate)
    return {'candidate': candidate, 'validation': gate, 'provider': parsed.hostname,
            'applied': False, 'executed': False, 'deployed': False,
            'warning': 'Remote provider received the source. Manual security review required.'}
