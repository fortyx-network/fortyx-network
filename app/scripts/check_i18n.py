#!/usr/bin/env python3
"""FORTYX UI i18n completeness checker.

Verifies, for the dashboard (fortress/ui/index.html) and the dedicated
explorer (fortress/ui/explorer/index.html) and every UI script:

1. Every key referenced by the UI (data-i18n / data-i18n-attr in HTML,
   t()/tr() calls in JS, including dynamically selected keys) exists in
   all four dictionaries (ja/en/zh/ko) of fortress/ui/i18n.js, and no
   dictionary key is unused.
2. The {placeholder} set of every key is identical across languages.
3. Every Japanese text node / attribute value in the HTML is covered by
   a data-i18n key whose Japanese dictionary value matches it exactly.
4. No Japanese string literal remains in the JS files outside a tr()
   fallback argument (the source string kept for no-i18n contexts).
5. The Japanese dictionary values for wallet keys (w.*) match the tr()
   fallbacks in fyx_wallet_v13.js, and the English values for
   wallet-connect keys (wc.*) match the tr() fallbacks in
   wallet_connect.js.

Run directly:  python3 scripts/check_i18n.py   (exit 1 on any problem)
Also driven by tests/test_i18n_20261117.py.
"""
import json
import re
import sys
from html import unescape
from html.parser import HTMLParser
from pathlib import Path

UI = Path(__file__).resolve().parents[1] / 'fortress' / 'ui'
HTML_FILES = ['index.html', 'explorer/index.html']
JS_FILES = ['dashboard.js', 'fortyx.js', 'explorer/explorer.js',
            'fyx_wallet_v13.js', 'wallet_connect.js']
LANGS = ('ja', 'en', 'zh', 'ko')
JA_RE = re.compile(r'[\u3040-\u30ff\u4e00-\u9fff]')
KEY_RE = re.compile(r'^(idx|exp|dash|fx|ex|w|wc)\.[A-Za-z0-9_.]+$')
PARAM_RE = re.compile(r'\{(\w+)\}')
# Exact strings allowed to stay untranslated without a key: the
# language switcher labels each language by its own autonym in every
# locale, and its aria-label is deliberately bilingual.
WHITELIST = {'日本語', '中文', 'Language / 表示言語'}
# fyx_wallet_v13.js starts with vendored crypto bundles (BIP39 wordlist
# data etc.); only the wallet UI section — from this marker on — is in
# scope for the Japanese-literal scan.
UI_SECTION_MARKERS = {
    'fyx_wallet_v13.js': 'const $=id=>document.getElementById(id);',
}
ATTRS = ('title', 'aria-label', 'placeholder', 'alt')

# ---------------------------------------------------------------- JS scan
REGEX_PREV_CHARS = set('(,=:[!&|?{};+-*%<>~^')
REGEX_PREV_WORDS = {'return', 'throw', 'case', 'in', 'of', 'new', 'typeof',
                    'instanceof', 'void', 'delete', 'yield', 'await'}


def _unescape(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == '\\' and i + 1 < len(s):
            n = s[i + 1]
            if n == 'n':
                out.append('\n'); i += 2
            elif n == 't':
                out.append('\t'); i += 2
            elif n == 'r':
                out.append('\r'); i += 2
            elif n == 'u' and len(s) >= i + 6:
                try:
                    out.append(chr(int(s[i + 2:i + 6], 16))); i += 6
                except ValueError:
                    out.append(n); i += 2
            elif n == 'x' and len(s) >= i + 4:
                try:
                    out.append(chr(int(s[i + 2:i + 4], 16))); i += 4
                except ValueError:
                    out.append(n); i += 2
            elif n == '\n':
                i += 2
            else:
                out.append(n); i += 2
        else:
            out.append(c); i += 1
    return ''.join(out)


def scan_js(src):
    """Return (literals, calls) — see the module docstring of the i18n
    task notes. literals: {value,start,end,kind}; calls: t()/tr() spans
    with top-level comma-split argument spans."""
    literals = []
    calls = []
    call_stack = []
    frames = []
    i, n = 0, len(src)
    prev_sig = ''
    seg_start = None

    def in_tpl():
        return frames and frames[-1]['type'] == 'tpl'

    while i < n:
        c = src[i]
        if in_tpl():
            if c == '\\':
                i += 2; continue
            if c == '`':
                literals.append({'value': _unescape(src[seg_start:i]), 'start': seg_start, 'end': i, 'kind': 'tplseg'})
                frames.pop(); i += 1; prev_sig = ')'; continue
            if c == '$' and i + 1 < n and src[i + 1] == '{':
                literals.append({'value': _unescape(src[seg_start:i]), 'start': seg_start, 'end': i, 'kind': 'tplseg'})
                frames.append({'type': 'expr', 'depth': 1})
                i += 2; prev_sig = '{'; continue
            i += 1; continue
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == '/' and (prev_sig in REGEX_PREV_CHARS or prev_sig in REGEX_PREV_WORDS or prev_sig == ''):
            j = i + 1
            in_class = False
            while j < n:
                if src[j] == '\\':
                    j += 2; continue
                if src[j] == '[':
                    in_class = True
                elif src[j] == ']':
                    in_class = False
                elif src[j] == '/' and not in_class:
                    break
                elif src[j] == '\n':
                    break
                j += 1
            i = j + 1
            while i < n and src[i].isalpha():
                i += 1
            prev_sig = ')'
            continue
        if c in '\'"':
            q = c
            j = i + 1
            while j < n:
                if src[j] == '\\':
                    j += 2; continue
                if src[j] == q:
                    break
                j += 1
            literals.append({'value': _unescape(src[i + 1:j]), 'start': i, 'end': j + 1, 'kind': q})
            i = j + 1; prev_sig = ')'; continue
        if c == '`':
            frames.append({'type': 'tpl'})
            seg_start = i + 1; i += 1; prev_sig = '('; continue
        if c == '{':
            if frames and frames[-1]['type'] == 'expr':
                frames[-1]['depth'] += 1
            if call_stack:
                call_stack[-1]['brace'] += 1
            prev_sig = '{'; i += 1; continue
        if c == '}':
            if frames and frames[-1]['type'] == 'expr':
                frames[-1]['depth'] -= 1
                if frames[-1]['depth'] == 0:
                    frames.pop(); seg_start = i + 1; i += 1; prev_sig = '}'; continue
            if call_stack:
                call_stack[-1]['brace'] -= 1
            prev_sig = '}'; i += 1; continue
        if c == '[':
            if call_stack:
                call_stack[-1]['brack'] += 1
            prev_sig = '['; i += 1; continue
        if c == ']':
            if call_stack:
                call_stack[-1]['brack'] -= 1
            prev_sig = ']'; i += 1; continue
        if c.isalpha() or c in '_$':
            j = i
            while j < n and (src[j].isalnum() or src[j] in '_$'):
                j += 1
            word = src[i:j]
            k = j
            while k < n and src[k] in ' \t\r\n':
                k += 1
            if word in ('t', 'tr') and k < n and src[k] == '(':
                call_stack.append({'name': word, 'start': i, 'args': [],
                                   'arg_start': k + 1, 'depth': 1, 'brace': 0, 'brack': 0})
                i = k + 1; prev_sig = '('; continue
            prev_sig = word; i = j; continue
        if c == '(' and call_stack:
            call_stack[-1]['depth'] += 1
            prev_sig = '('; i += 1; continue
        if c == ')' and call_stack:
            top = call_stack[-1]
            top['depth'] -= 1
            if top['depth'] == 0:
                top['args'].append((top['arg_start'], i))
                top['end'] = i + 1
                calls.append({k2: top[k2] for k2 in ('name', 'start', 'end', 'args')})
                call_stack.pop()
            prev_sig = ')'; i += 1; continue
        if c == ',' and call_stack:
            top = call_stack[-1]
            if top['depth'] == 1 and top['brace'] == 0 and top['brack'] == 0:
                top['args'].append((top['arg_start'], i))
                top['arg_start'] = i + 1
            prev_sig = ','; i += 1; continue
        if not c.isspace():
            prev_sig = c
        i += 1
    return literals, calls


_LITERAL_RE = re.compile(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", re.S)


def _literal_value(text):
    m = _LITERAL_RE.fullmatch(text.strip())
    if not m:
        return None
    return _unescape(m.group(1) if m.group(1) is not None else m.group(2))


def _concat_value(text):
    parts = []
    depth = 0
    start = 0
    spans = []
    for idx, ch in enumerate(text):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif ch == '+' and depth == 0:
            spans.append(text[start:idx])
            start = idx + 1
    spans.append(text[start:])
    for sp in spans:
        v = _literal_value(sp)
        if v is None:
            return None
        parts.append(v)
    return ''.join(parts)


def call_key_args(src, calls):
    out = []
    for call in calls:
        args = call['args']
        if not args:
            continue
        key = _literal_value(src[args[0][0]:args[0][1]])
        if key is None:
            continue
        fallback = None
        if call['name'] == 'tr' and len(args) >= 2:
            fallback = _concat_value(src[args[1][0]:args[1][1]])
        out.append({'key': key, 'fallback': fallback, 'start': call['start'],
                    'end': call['end'], 'name': call['name']})
    return out


# ---------------------------------------------------------------- checks

def load_dicts(ui_dir=UI):
    src = (Path(ui_dir) / 'i18n.js').read_text(encoding='utf-8')
    start = src.index('var DICT = ') + len('var DICT = ')
    dicts, _ = json.JSONDecoder().raw_decode(src[start:])
    return dicts


class _HTMLScan(HTMLParser):
    """Collect (element, text-chunk) and attribute coverage facts."""

    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.stack = []
        self.texts = []   # (parent_attrs, chunk)
        self.elems = []   # (tag, attrs, full_text, has_elem_children)

    def handle_starttag(self, tag, attrs):
        el = {'tag': tag, 'attrs': dict(attrs), 'text': [], 'elem_kids': 0}
        if self.stack:
            self.stack[-1]['elem_kids'] += 1
        self.stack.append(el)

    def handle_startendtag(self, tag, attrs):
        if self.stack:
            self.stack[-1]['elem_kids'] += 1
        self.elems.append((tag, dict(attrs), '', False))

    def handle_data(self, data):
        if self.stack:
            self.stack[-1]['text'].append(data)
            self.texts.append((self.stack[-1]['attrs'], data, self.stack[-1]['tag']))

    def handle_entityref(self, name):
        self.handle_data('&%s;' % name)

    def handle_charref(self, name):
        self.handle_data('&#%s;' % name)

    def handle_endtag(self, tag):
        for j in range(len(self.stack) - 1, -1, -1):
            if self.stack[j]['tag'] == tag:
                el = self.stack[j]
                del self.stack[j:]
                self.elems.append((el['tag'], el['attrs'], ''.join(el['text']), el['elem_kids'] > 0))
                if self.stack:
                    self.stack[-1]['text'].extend(el['text'])
                break


def check_all(ui_dir=UI):
    ui_dir = Path(ui_dir)
    problems = []
    dicts = load_dicts(ui_dir)
    ja = dicts.get('ja', {})

    # ---- used keys
    used = set()
    html_scans = {}
    for f in HTML_FILES:
        raw = (ui_dir / f).read_text(encoding='utf-8')
        scan = _HTMLScan()
        scan.feed(raw)
        html_scans[f] = scan
        for m in re.finditer(r'data-i18n="([^"]+)"', raw):
            used.add(m.group(1))
        for m in re.finditer(r'data-i18n-attr="([^"]+)"', raw):
            for pair in m.group(1).split(';'):
                used.add(pair.split(':', 1)[1])
    js_data = {}
    for f in JS_FILES:
        src = (ui_dir / f).read_text(encoding='utf-8')
        literals, calls = scan_js(src)
        kas = call_key_args(src, calls)
        js_data[f] = (src, literals, calls, kas)
        for k in kas:
            used.add(k['key'])
        # dynamically selected keys (e.g. t(cond ? 'a.b' : 'c.d')): any
        # key-shaped literal inside a t()/tr() call span counts as used.
        for lit in literals:
            if KEY_RE.match(lit['value']) and any(c['start'] <= lit['start'] < c['end'] for c in calls):
                used.add(lit['value'])

    # ---- 1. dictionary completeness
    for lang in LANGS:
        d = dicts.get(lang)
        if d is None:
            problems.append('dictionary missing for language %s' % lang)
            continue
        for key in sorted(used - set(d)):
            problems.append('%s: key used by UI but missing: %s' % (lang, key))
        for key in sorted(set(d) - used):
            problems.append('%s: dictionary key never used: %s' % (lang, key))
        for key, value in d.items():
            if not isinstance(value, str) or value == '':
                problems.append('%s: empty value for key %s' % (lang, key))

    # ---- 2. placeholder parity
    for key in sorted(ja):
        ref = set(PARAM_RE.findall(ja[key]))
        for lang in LANGS:
            if key in dicts.get(lang, {}):
                got = set(PARAM_RE.findall(dicts[lang][key]))
                if got != ref:
                    problems.append('%s: placeholders differ for %s: %s vs ja %s'
                                    % (lang, key, sorted(got), sorted(ref)))

    # ---- 3. HTML coverage
    for f, scan in html_scans.items():
        for attrs, chunk, tag in scan.texts:
            text = unescape(chunk).strip()
            if not text or not JA_RE.search(text):
                continue
            if tag in ('script', 'style'):
                continue
            if text in WHITELIST:
                continue
            key = attrs.get('data-i18n')
            if not key:
                problems.append('%s: uncovered Japanese text: %r' % (f, text[:60]))
            elif ja.get(key) != text:
                problems.append('%s: text for %s is %r but ja dictionary has %r'
                                % (f, key, text[:60], str(ja.get(key))[:60]))
        for tag, attrs, full_text, has_elem_kids in scan.elems:
            for a in ATTRS:
                v = attrs.get(a)
                if v and JA_RE.search(v) and unescape(v).strip() not in WHITELIST:
                    spec = attrs.get('data-i18n-attr', '')
                    pairs = dict(p.split(':', 1) for p in spec.split(';') if ':' in p)
                    key = pairs.get(a)
                    if not key:
                        problems.append('%s: uncovered Japanese attribute %s=%r' % (f, a, v[:60]))
                    elif ja.get(key) != unescape(v).strip():
                        problems.append('%s: attribute %s for %s mismatch' % (f, a, key))
            key = attrs.get('data-i18n')
            if key and not has_elem_kids:
                text = unescape(full_text).strip()
                if text and ja.get(key) != text:
                    problems.append('%s: element text for %s mismatch' % (f, key))

    # ---- 4/5. JS literal coverage + fallback parity
    for f, (src, literals, calls, kas) in js_data.items():
        fallback_spans = []
        for k in kas:
            if k['name'] == 'tr':
                call = next(c for c in calls if c['start'] == k['start'])
                if len(call['args']) >= 2:
                    fallback_spans.append(call['args'][1])
        marker = UI_SECTION_MARKERS.get(f)
        scope_from = src.index(marker) if marker else 0
        for lit in literals:
            if not JA_RE.search(lit['value']):
                continue
            if lit['start'] < scope_from:
                continue
            if any(s <= lit['start'] and lit['end'] <= e for s, e in fallback_spans):
                continue
            problems.append('%s: Japanese literal outside tr() fallback: %r'
                            % (f, lit['value'][:60]))
        for k in kas:
            if k['fallback'] is None:
                continue
            if k['key'].startswith('w.'):
                if ja.get(k['key']) != k['fallback']:
                    problems.append('%s: ja dictionary for %s differs from wallet tr() fallback'
                                    % (f, k['key']))
            if k['key'].startswith('wc.'):
                if dicts.get('en', {}).get(k['key']) != k['fallback']:
                    problems.append('%s: en dictionary for %s differs from wallet-connect tr() fallback'
                                    % (f, k['key']))
    return problems


def main():
    problems = check_all()
    if problems:
        print('i18n check FAILED (%d problems):' % len(problems))
        for p in problems:
            print(' -', p)
        return 1
    dicts = load_dicts()
    print('i18n check OK: %d keys x %d languages, no uncovered strings'
          % (len(dicts['ja']), len(dicts)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
